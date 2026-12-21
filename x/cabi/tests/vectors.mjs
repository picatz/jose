// Generate fresh credentials offline with an independent Ed25519 implementation.
import { constants, createHash, generateKeyPairSync, sign } from "node:crypto";
import { writeFileSync } from "node:fs";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
function jwt(claims = {}, header = {}, key = privateKey) {
  const h = encode({ alg: "Ed25519", typ: "JWT", ...header });
  const c = encode({
    iss: "https://issuer.example", aud: ["orders", "other"], sub: "Zoë",
    exp: Math.floor(Date.now() / 1000) + 600, ...claims,
  });
  const input = h + "." + c;
  return input + "." + sign(null, Buffer.from(input), key).toString("base64url");
}

const raw = jwt();
const exact = '{"iss":"https://issuer.example", "aud":"orders","order":9007199254740993,"exp":' +
  (Math.floor(Date.now() / 1000) + 600) + '}';
const message = encode({alg: "Ed25519", typ: "JWT"}) + "." + Buffer.from(exact).toString("base64url");
const signed = message + "." + sign(null, Buffer.from(message), privateKey).toString("base64url");
writeFileSync("build/claims", exact + "\n" + signed + "\n");
const cases = [
  raw, jwt({ iss: "other" }), jwt({ aud: "wrong" }), jwt({ exp: 1 }),
  jwt({ exp: undefined }), jwt({ cnf: {} }), jwt({ sub: "" }), jwt({ sub: 1 }),
  jwt({ sub: "x\0y" }), jwt({}, { typ: "at+jwt" }), jwt({}, { alg: "EdDSA" }),
  jwt({}, {}, generateKeyPairSync("ed25519").privateKey),
  raw.slice(0, -4) + "!", "invalid",
];
writeFileSync("build/key", Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url"));
writeFileSync("build/tokens", cases.join("\n") + "\n");

// Exercise the complete JWKS path with signatures produced by Node/OpenSSL.
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const rows = [];
function vector(alg, pair, hash, options = {}) {
  const jwk = { ...pair.publicKey.export({format: "jwk"}), kid: "active", alg };
  const h = encode({ alg, typ: "JWT", kid: jwk.kid });
  const c = encode({
    iss: "https://issuer.example", aud: "orders", sub: "Zoë",
    exp: Math.floor(Date.now() / 1000) + 600,
  });
  const input = h + "." + c;
  const signature = sign(hash, Buffer.from(input), {key: pair.privateKey, ...options});
  rows.push([alg, JSON.stringify({keys: [jwk]}), input + "." + signature.toString("base64url")].join("\t"));
}

vector("Ed25519", {publicKey, privateKey}, null);
for (const [bits, namedCurve] of [[256, "P-256"], [384, "P-384"], [512, "P-521"]]) {
  const hash = "sha" + bits;
  vector("ES" + bits, generateKeyPairSync("ec", {namedCurve}), hash, {dsaEncoding: "ieee-p1363"});
  vector("RS" + bits, rsa, hash);
  vector("PS" + bits, rsa, hash, {padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: bits / 8});
}
for (const size of [44, 65, 87]) {
  vector("ML-DSA-" + size, generateKeyPairSync("ml-dsa-" + size), null);
}
writeFileSync("build/algorithms", rows.join("\n") + "\n");

// Public data only. Re-publish the first key under a different ID to
// check that revocation follows the key across aliases.
const next = generateKeyPairSync("ed25519");
const first = { ...publicKey.export({format: "jwk"}), kid: "first" };
const second = { ...next.publicKey.export({format: "jwk"}), kid: "second" };
const alias = { ...first, kid: "alias" };
const set = (...keys) => JSON.stringify({keys});
const canonical = JSON.stringify({crv: first.crv, kty: first.kty, x: first.x});
writeFileSync("build/rotation", [
  set(first), set(first, second), set(second), set(alias, second),
  jwt({}, {kid: "first"}), jwt({}, {kid: "second"}, next.privateKey),
  jwt({}, {kid: "alias"}), createHash("sha256").update(canonical).digest("base64url"),
].join("\n") + "\n");
