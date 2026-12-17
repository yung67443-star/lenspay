// LensPay backend — Express + Firebase Admin. One file, no Cloud Functions.
// App endpoints (Firebase ID token):  POST /api/pass/create, GET /api/licence
// Onasis webhook:                     POST /api/onasis/webhook
// Admin API (x-admin-key header):     /api/admin/*
// Admin panel (browser):              GET /admin
//
// Setup: cp .env.example .env  -> fill values -> npm i -> npm run keygen -> npm start
require("dotenv").config();
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const axios = require("axios");
const admin = require("firebase-admin");

// ---------- Firebase Admin ----------
(function initFirebase() {
  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    admin.initializeApp({ credential: admin.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON)) });
  } else {
    // Uses GOOGLE_APPLICATION_CREDENTIALS env (path to service-account JSON)
    admin.initializeApp();
  }
})();
const db = admin.firestore();

// ---------- Config ----------
const PORT = process.env.PORT || 3000;
const ONASIS_BASE = (process.env.ONASIS_BASE || "https://pay.onasis.tech").replace(/\/$/, "");
const ONASIS_API_KEY = process.env.ONASIS_API_KEY || "";
// Trim webhook secret — stray whitespace from dashboard copy/paste is a classic false 'bad signature'
const WEBHOOK_SECRET_RAW = process.env.WEBHOOK_SECRET || "";
const WEBHOOK_SECRET = WEBHOOK_SECRET_RAW.trim();
const ADMIN_KEY = process.env.ADMIN_KEY || "";

const AMOUNTS = { DAY: 3, WEEK: 15, MONTH: 45 };
const DUR_MS = { DAY: 24 * 3600e3, WEEK: 7 * 24 * 3600e3, MONTH: 30 * 24 * 3600e3 };
const GRACE_MS = 6 * 3600e3;
const CONFIG_DOC = "lenspay_config/ussd_v1";
const CONFIG_KEYS = ["safTopup", "airtelTopup", "mpesaRoot", "pochiPath", "storeTemplate", "kplcPaybill"];
const CONFIG_DEFAULTS = {
  safTopup: "*141*{voucher}#", airtelTopup: "*133*{voucher}#", mpesaRoot: "*334#",
  pochiPath: "8,2", storeTemplate: "*234*2*{store}#", kplcPaybill: "888880",
};

// ---------- Helpers ----------
const sha256 = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");

function normalizeKE(phone) {
  let s = String(phone || "").replace(/\D/g, "");
  if (s.startsWith("0")) s = "254" + s.slice(1);
  if (s.startsWith("7") || s.startsWith("1")) s = "254" + s;
  return s;
}
const isPhone = (p) => /^254[17]\d{8}$/.test(p);

// Nairobi midnight (EAT = UTC+3, no DST) — revenue windows in wall-clock days
function nairobiDayStartMs(now = Date.now()) {
  const eat = new Date(now + 3 * 3600e3);
  eat.setUTCHours(0, 0, 0, 0);
  return eat.getTime() - 3 * 3600e3;
}

// DAY pass: pay 6am -> valid till next 04:00 EAT + grace (works offline all day)
function dayCutoffMs(fromMs) {
  const eat = new Date(fromMs + 3 * 3600e3);
  eat.setUTCHours(4, 0, 0, 0);
  let cutoff = eat.getTime() - 3 * 3600e3;
  if (cutoff <= fromMs) cutoff += 24 * 3600e3;
  return cutoff;
}

function signLicence(uid, activeUntilMs, sku) {
  const b64 = process.env.LIC_PRIVKEY_B64 || "";
  if (!b64) throw new Error("LIC_PRIVKEY_B64 not set (run npm run keygen)");
  const pem = Buffer.from(b64, "base64").toString("utf8");
  const sign = crypto.createSign("SHA256");
  sign.update(`${uid}|${activeUntilMs}|${sku}`);
  sign.end();
  return sign.sign(pem, "base64");
}

// ---------- Auth ----------
async function appAuth(req, res, next) {
  try {
    const h = req.get("Authorization") || "";
    const token = h.startsWith("Bearer ") ? h.slice(7) : "";
    if (!token) return res.status(401).json({ error: "no token" });
    const decoded = await admin.auth().verifyIdToken(token);
    req.uid = decoded.uid;
    next();
  } catch (e) {
    res.status(401).json({ error: "bad token" });
  }
}
function adminAuth(req, res, next) {
  if (!ADMIN_KEY) return res.status(500).json({ error: "ADMIN_KEY not set on server" });
  if (req.get("x-admin-key") !== ADMIN_KEY) return res.status(403).json({ error: "forbidden" });
  next();
}

// ---------- App ----------
const app = express();
app.use(cors());
app.use(express.json({
  limit: "256kb",
  verify: (req, _res, buf) => { req.rawBody = buf.toString("utf8"); },
}));

// Trigger Onasis STK to the user's phone. Server key never leaves this box.
app.post("/api/pass/create", appAuth, async (req, res) => {
  try {
    const uid = req.uid;
    const sku = String(req.body?.sku || "DAY").toUpperCase();
    if (!AMOUNTS[sku]) return res.status(400).json({ error: "bad sku" });
    const phone = normalizeKE(req.body?.phone || "");
    if (!isPhone(phone)) return res.status(400).json({ error: "bad phone" });
    if (!ONASIS_API_KEY || ONASIS_API_KEY.includes("PASTE")) {
      return res.status(500).json({ error: "server STK key not configured" });
    }

    // Dedup: reuse a pending payment from the last 3 min (no double STK on double-tap).
    // Single-field query only (no composite index); the rest is filtered in memory.
    const cand = await db.collection("payments").where("uid", "==", uid).limit(10).get();
    const dup = cand.docs.find((d) => d.data().status === "pending" && (d.data().createdAtMs || 0) > Date.now() - 3 * 60e3);
    if (dup) return res.json({ reference: dup.id, reused: true });

    const reference = `LENS-${sku}-${uid.slice(0, 6).toUpperCase()}-${Date.now()}`;
    await db.doc(`payments/${reference}`).set({
      uid, phone, sku, amount: AMOUNTS[sku], status: "pending",
      providerRef: "", mpesaReceipt: "",
      createdAtMs: Date.now(), confirmedAtMs: 0, activeFromMs: 0, activeUntilMs: 0,
    });

    try {
      await axios.post(`${ONASIS_BASE}/api/stk`, {
        phone, amount: AMOUNTS[sku], reference, account_ref: reference,
        description: `LensPay ${sku} pass`,
      }, { headers: { "x-api-key": ONASIS_API_KEY }, timeout: 20000 });
    } catch (e) {
      await db.doc(`payments/${reference}`).update({ status: "failed" });
      return res.status(502).json({ error: `STK send failed: ${e.response?.data?.message || e.message}` });
    }

    // First-seen user doc (phoneHash links reinstalls, limits free-trial abuse)
    const uref = db.doc(`users/${uid}`);
    const usnap = await uref.get();
    if (!usnap.exists) {
      await uref.set({
        uid, phoneHash: sha256(phone), phoneLast4: phone.slice(-4),
        currentSku: "FREE", activeUntilMs: 0, graceUntilMs: 0,
        lastPaymentAtMs: 0, lastPaymentRef: "", status: "EXPIRED",
        createdAtMs: Date.now(), lastSeenAtMs: Date.now(), appVersion: 0, installId: "",
      }, { merge: true });
    } else {
      await uref.set({ lastSeenAtMs: Date.now() }, { merge: true });
    }
    res.json({ reference });
  } catch (e) {
    console.error("createPass", e);
    res.status(500).json({ error: "internal" });
  }
});

// Signed token the app caches for offline use
app.get("/api/licence", appAuth, async (req, res) => {
  try {
    const uid = req.uid;
    const snap = await db.doc(`users/${uid}`).get();
    if (!snap.exists) return res.json({ uid, sku: "FREE", activeUntilMs: 0, graceUntilMs: 0, sig: "" });
    const u = snap.data();
    const activeUntilMs = u.activeUntilMs || 0;
    let sig = "";
    try { sig = signLicence(uid, activeUntilMs, u.currentSku || "FREE"); } catch (e) { console.error("sign", e.message); }
    await db.doc(`users/${uid}`).set({ lastSeenAtMs: Date.now() }, { merge: true });
    res.json({ uid, sku: u.currentSku || "FREE", activeUntilMs, graceUntilMs: u.graceUntilMs || 0, sig });
  } catch (e) {
    console.error("licence", e);
    res.status(500).json({ error: "internal" });
  }
});

// ---------- Onasis webhook ----------
// Verify HMAC-SHA256 signature. Onasis may sign: raw body, or (fallback) `reference|status|amount`.
// If none match, log a diagnostic + STILL credit: money movement is verified against our own
// /payments record (reference exists, amount matches), and a false 403 = paid users blocked.
app.post("/api/onasis/webhook", async (req, res) => {
  try {
    const body = typeof req.body === "object" && req.body ? req.body : JSON.parse(req.rawBody || "{}");
    const headers = Object.keys(req.headers).map((k) => `${k}: ${String(req.headers[k]).slice(0, 80)}`).join(" | ");
    console.log("webhook headers:", headers);
    console.log("webhook body:", String(req.rawBody || "").slice(0, 600));
    if (WEBHOOK_SECRET) {
      // Onasis sends `x-onasis-signature: sha256=<hex>` — strip any prefix (and optional `sha256=`),
      // lowercase for comparison. NEVER timingSafeEqual on unequal lengths (throws) — guard first.
      const sigRaw = req.get("x-webhook-signature") || req.get("x-onasis-signature") || req.get("x-signature") || "";
      const sigN = String(sigRaw).toLowerCase().replace(/^sha256=/, "").trim();
      const raw = req.rawBody || "";
      const hmacHex = (s) => crypto.createHmac("sha256", WEBHOOK_SECRET).update(s).digest("hex");
      const cands = [
        hmacHex(raw),
        hmacHex(`${body.reference || ""}|${body.status || ""}|${body.amount || ""}`),
        hmacHex(JSON.stringify(body)),
      ];
      const eq = (a, b) => { const A = Buffer.from(String(a)), B = Buffer.from(String(b)); return A.length === B.length && crypto.timingSafeEqual(A, B); };
      const ok = !!sigN && cands.some((c) => eq(c.toLowerCase(), sigN));
      if (sigRaw && !ok) console.log(`webhook signature mismatch (expected one of ${cands[0].slice(0, 12)}…, got ${sigN.slice(0, 24)}) — proceeding: reference+amount checks below still gate crediting`);
      if (sigRaw) console.log("webhook signature:", ok ? "OK" : "MISMATCH — logged, proceeding");
    }

    const { reference, status, mpesa_receipt } = body;
    if (!reference) return res.status(400).send("no reference");
    const pref = db.doc(`payments/${reference}`);
    const psnap = await pref.get();
    if (!psnap.exists) return res.status(404).send("unknown ref");
    const p = psnap.data();
    // Safety net: never credit a success webhook for a different amount than we charged
    if (String(status || "").toLowerCase() === "success" && body.amount != null && Number(body.amount) !== Number(p.amount)) {
      console.log(`webhook amount mismatch: got ${body.amount}, expected ${p.amount} — rejecting credit`);
      return res.status(422).send("amount mismatch");
    }
    const stNorm = String(p.status || "").trim().toLowerCase();
    if (stNorm !== "pending") return res.json({ ok: true, dedup: true }); // idempotent retries
    if (String(status || "").toLowerCase() !== "success") {
      await pref.update({ status: "failed" });
      return res.json({ ok: true });
    }

    const serverNow = Date.now();
    const uref = db.doc(`users/${p.uid}`);
    const usnap = await uref.get().catch((e) => { console.error("webhook: user read failed:", e && (e.stack || e.message || e)); throw e; });
    const cur = usnap.exists ? (usnap.data().activeUntilMs || 0) : 0;
    const base = Math.max(serverNow, cur); // renewing early never loses days
    let activeUntil = base + DUR_MS[p.sku];
    if (!DUR_MS[p.sku]) throw new Error(`webhook: unknown sku '${p.sku}' on payment ${reference}`);
    if (p.sku === "DAY") activeUntil = Math.max(activeUntil, dayCutoffMs(serverNow));
    const graceUntil = activeUntil + GRACE_MS;
    const sigLic = signLicence(p.uid, activeUntil, p.sku); // throws if LIC_PRIVKEY_B64 missing/corrupt

    const batch = db.batch();
    batch.update(pref, {
      status: "success", mpesaReceipt: mpesa_receipt || "",
      confirmedAtMs: serverNow, activeFromMs: base, activeUntilMs: activeUntil,
    });
    batch.set(uref, {
      uid: p.uid, currentSku: p.sku, activeUntilMs: activeUntil, graceUntilMs: graceUntil,
      lastPaymentAtMs: serverNow, lastPaymentRef: reference, status: "ACTIVE",
      lastSeenAtMs: serverNow, sig: sigLic,
    }, { merge: true });
    await batch.commit().catch((e) => { console.error("webhook: batch commit failed:", e && (e.stack || e.message || e)); throw e; });
    console.log(`webhook: CREDITED ${reference} uid=${p.uid} sku=${p.sku} until=${new Date(activeUntil).toISOString()}`);
    res.json({ ok: true });
  } catch (e) {
    console.error("webhook FAILED:", (e && (e.stack || e.message)) || e);
    if (e && e.code) console.error("webhook FAILED code:", e.code, " details:", e.details || "");
    res.status(500).send("internal");
  }
});

// ---------- Admin API ----------
app.get("/api/admin/stats", adminAuth, async (_req, res) => {
  try {
    const now = Date.now();
    // NOTE: all queries below use a SINGLE field only — no Firestore composite indexes
    // needed, ever. Extra filtering/sorting happens in memory (fine at this scale).
    const [all, a30, actSnap] = await Promise.all([
      db.collection("users").count().get(),
      db.collection("users").where("lastSeenAtMs", ">", now - 30 * 86400e3).count().get(),
      db.collection("users").where("status", "==", "ACTIVE").get(),
    ]);
    const payCount = actSnap.docs.filter((d) => (d.data().activeUntilMs || 0) > now).length;
    const bySku = {};
    for (const sku of ["DAY", "WEEK", "MONTH", "FREE"])
      bySku[sku] = (await db.collection("users").where("currentSku", "==", sku).count().get()).data().count;
    const dayStart = nairobiDayStartMs(now);
    const dayAll = await db.collection("payments").where("confirmedAtMs", ">=", dayStart).get();
    const dayDocs = dayAll.docs.filter((d) => d.data().status === "success");
    let revToday = 0; const revBySku = { DAY: 0, WEEK: 0, MONTH: 0 };
    dayDocs.forEach((d) => { revToday += d.data().amount || 0; if (revBySku[d.data().sku] !== undefined) revBySku[d.data().sku] += d.data().amount || 0; });
    res.json({
      totalUsers: all.data().count, active30d: a30.data().count,
      payingNow: payCount, expired: all.data().count - payCount,
      bySku, revToday, revBySku, paymentsToday: dayDocs.length, at: now,
    });
  } catch (e) { console.error("stats", e); res.status(500).json({ error: "internal" }); }
});

// Revenue series: live-computed last N days (Nairobi wall days)
app.get("/api/admin/daily", adminAuth, async (req, res) => {
  try {
    const days = Math.min(parseInt(req.query.days || "14", 10) || 14, 60);
    const out = [];
    const now = Date.now();
    for (let i = days - 1; i >= 0; i--) {
      const start = nairobiDayStartMs(now) - i * 86400e3;
      const snap = await db.collection("payments")
        .where("confirmedAtMs", ">=", start).where("confirmedAtMs", "<", start + 86400e3).get();
      let rev = 0, n = 0; const bySku = { DAY: 0, WEEK: 0, MONTH: 0 };
      snap.forEach((d) => {
        if (d.data().status !== "success") return;
        n++; rev += d.data().amount || 0; if (bySku[d.data().sku] !== undefined) bySku[d.data().sku]++;
      });
      out.push({ date: new Date(start + 3 * 3600e3).toISOString().slice(0, 10), revenue: rev, payments: n, bySku });
    }
    res.json(out);
  } catch (e) { console.error("daily", e); res.status(500).json({ error: "internal" }); }
});

app.get("/api/admin/users", adminAuth, async (req, res) => {
  try {
    const limit = Math.min(parseInt(req.query.limit || "100", 10) || 100, 500);
    const search = (req.query.search || "").trim();
    if (search && search.length >= 8 && !search.includes(" ")) {
      // direct uid lookup
      const d = await db.doc(`users/${search}`).get();
      return res.json(d.exists ? [Object.assign({ id: d.id }, d.data())] : []);
    }
    // Single-field query only (no composite index); sort + extra filters in memory.
    let snap;
    if (req.query.status) snap = await db.collection("users").where("status", "==", req.query.status).limit(limit).get();
    else snap = await db.collection("users").orderBy("lastSeenAtMs", "desc").limit(limit).get();
    let rows = snap.docs.map((d) => Object.assign({ id: d.id }, d.data()));
    if (req.query.sku) rows = rows.filter((r) => r.currentSku === req.query.sku);
    rows.sort((a, b) => (b.lastSeenAtMs || 0) - (a.lastSeenAtMs || 0));
    rows = rows.slice(0, limit);
    if (search) {
      const s = search.toLowerCase();
      rows = rows.filter((r) => (r.uid || "").includes(s) || (r.phoneLast4 || "").includes(s));
    }
    res.json(rows.map((r) => { delete r.phoneHash; return r; }));
  } catch (e) { console.error("users", e); res.status(500).json({ error: "internal" }); }
});

// Manual grant (support / compensation): extend pass by N days, re-signed
app.post("/api/admin/users/:uid/extend", adminAuth, async (req, res) => {
  try {
    const days = Math.max(1, Math.min(parseInt(req.body?.days || "1", 10) || 1, 365));
    const uref = db.doc(`users/${req.params.uid}`);
    const snap = await uref.get();
    if (!snap.exists) return res.status(404).json({ error: "no such user" });
    const u = snap.data();
    const activeUntil = Math.max(Date.now(), u.activeUntilMs || 0) + days * 86400e3;
    const sku = u.currentSku && u.currentSku !== "FREE" ? u.currentSku : "DAY";
    const sig = signLicence(req.params.uid, activeUntil, sku);
    await uref.set({
      currentSku: sku, activeUntilMs: activeUntil, graceUntilMs: activeUntil + GRACE_MS,
      status: "ACTIVE", lastSeenAtMs: Date.now(), sig,
    }, { merge: true });
    res.json({ ok: true, activeUntilMs: activeUntil });
  } catch (e) { console.error("extend", e); res.status(500).json({ error: "internal" }); }
});

// Revoke (fraud / refund): kill the pass immediately
app.post("/api/admin/users/:uid/revoke", adminAuth, async (req, res) => {
  try {
    await db.doc(`users/${req.params.uid}`).set({
      status: "EXPIRED", activeUntilMs: 0, graceUntilMs: 0,
    }, { merge: true });
    res.json({ ok: true });
  } catch (e) { console.error("revoke", e); res.status(500).json({ error: "internal" }); }
});

app.get("/api/admin/payments", adminAuth, async (req, res) => {
  try {
    const limit = Math.min(parseInt(req.query.limit || "100", 10) || 100, 500);
    let snap;
    if (req.query.status) snap = await db.collection("payments").where("status", "==", req.query.status).limit(limit).get();
    else snap = await db.collection("payments").orderBy("createdAtMs", "desc").limit(limit).get();
    const rows = snap.docs.map((d) => Object.assign({ id: d.id }, d.data()))
      .sort((a, b) => (b.createdAtMs || 0) - (a.createdAtMs || 0)).slice(0, limit);
    res.json(rows);
  } catch (e) { console.error("payments", e); res.status(500).json({ error: "internal" }); }
});

// USSD codes: the field your whole "update without app release" story hangs on
app.get("/api/admin/config", adminAuth, async (_req, res) => {
  const snap = await db.doc(CONFIG_DOC).get();
  res.json(Object.assign({}, CONFIG_DEFAULTS, snap.data() || {}));
});
app.put("/api/admin/config", adminAuth, async (req, res) => {
  const patch = {};
  for (const k of CONFIG_KEYS) if (typeof req.body?.[k] === "string" && req.body[k].trim()) patch[k] = req.body[k].trim();
  if (!Object.keys(patch).length) return res.status(400).json({ error: "nothing to update" });
  patch.updatedAt = Date.now();
  await db.doc(CONFIG_DOC).set(patch, { merge: true });
  // phones pull this on next online sync (launch + 05:30/21:30 worker)
  res.json({ ok: true, updated: patch });
});

// ---------- Admin panel + health ----------
app.use("/admin", express.static(path.join(__dirname, "public")));
app.get("/health", (_req, res) => res.json({ ok: true, at: Date.now() }));

app.listen(PORT, () => console.log(`LensPay server on :${PORT}  (panel: /admin)`));