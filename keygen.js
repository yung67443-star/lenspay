// One-time ECC keypair generator for LensPay licences.
// Run: npm run keygen
//   - PRIVATE (base64) -> .env  LIC_PRIVKEY_B64  (server only, NEVER in the app)
//   - PUBLIC  (base64) -> LicenceManagerV4.PUBLIC_KEY_B64 (paste in Android app)
const { generateKeyPairSync } = require("crypto");

const { publicKey, privateKey } = generateKeyPairSync("ec", {
  namedCurve: "prime256v1",
  publicKeyEncoding: { type: "spki", format: "der" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

console.log("=== .env  (server) ===");
console.log("LIC_PRIVKEY_B64=" + Buffer.from(privateKey).toString("base64"));
console.log("");
console.log("=== LicenceManagerV4.kt  (Android app) ===");
console.log("PUBLIC_KEY_B64 = \"" + publicKey.toString("base64") + "\"");
