// Generate fresh credentials offline with an independent Ed25519 implementation.
import { generateKeyPairSync, sign } from "node:crypto";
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
const cases = [
  raw, jwt({ iss: "other" }), jwt({ aud: "wrong" }), jwt({ exp: 1 }),
  jwt({ exp: undefined }), jwt({ cnf: {} }), jwt({ sub: "" }), jwt({ sub: 1 }),
  jwt({ sub: "x\0y" }), jwt({}, { typ: "at+jwt" }), jwt({}, { alg: "EdDSA" }),
  jwt({}, {}, generateKeyPairSync("ed25519").privateKey),
  raw.slice(0, -4) + "!", "invalid",
];
writeFileSync("build/key", Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url"));
writeFileSync("build/tokens", cases.join("\n") + "\n");
