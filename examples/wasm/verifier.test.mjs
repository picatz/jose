import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { createVerifier } from "./verifier.mjs";

await import(pathToFileURL(process.argv[2]));
const module = await WebAssembly.compile(await readFile(process.argv[3]));
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const config = {
  issuer: "https://issuer.example",
  audience: "orders",
  publicKey: publicKey.export({ format: "jwk" }).x,
};
const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
function token(overrides = {}, key = privateKey) {
  const header = encode({ alg: "Ed25519", typ: "JWT" });
  const claims = encode({
    iss: config.issuer, aud: config.audience, sub: "alice",
    exp: Math.floor(Date.now() / 1000) + 60, ...overrides,
  });
  const input = header + "." + claims;
  return input + "." + sign(null, Buffer.from(input), key).toString("base64url");
}

const [orders, other] = await Promise.all([
  createVerifier(module, config),
  createVerifier(module, { ...config, audience: "other" }),
]);
try {
  const raw = token();
  assert.equal(orders.subject(raw), "alice");
  assert.equal(other.subject(raw), null);
  assert.equal(orders.subject(token({ aud: ["other", "orders"] })), "alice");
  for (const bad of [
    token({ iss: "wrong" }), token({ exp: 1 }), token({ sub: "" }),
    token({ cnf: {} }), token({}, generateKeyPairSync("ed25519").privateKey),
    null, "x".repeat(16385), "malformed",
  ]) assert.equal(orders.subject(bad), null);
  await orders.close();
  assert.throws(() => orders.subject(raw), /closed/);
  assert.equal(other.subject(token({ aud: "other" })), "alice");
} finally {
  await Promise.all([orders.close(), other.close()]);
}
await assert.rejects(createVerifier(module, { ...config, publicKey: "_".repeat(43) }));
