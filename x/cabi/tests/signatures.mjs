// Exchange only disposable test keys over pipes. No key files or credentials.
import { constants, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const encode = value => Buffer.from(value).toString("base64url");
const data = Buffer.from([0, 255, 46, 128]);
function options(alg, key) {
  if (alg === "ES256") return {key, dsaEncoding: "ieee-p1363"};
  if (alg === "PS256") return {key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32};
  return {key};
}
const hash = alg => alg.endsWith("256") ? "sha256" : null;

if (process.argv[2] === "generate") {
  const rows = [];
  for (const [alg, type, config] of [
    ["Ed25519", "ed25519"], ["ES256", "ec", {namedCurve: "P-256"}],
    ["PS256", "rsa", {modulusLength: 2048}],
    ...[44,65,87].map(n => ["ML-DSA-" + n, "ml-dsa-" + n]),
  ]) {
    const {publicKey, privateKey} = generateKeyPairSync(type, config);
    const input = encode(JSON.stringify({alg})) + "." + encode(data);
    const signature = sign(hash(alg), Buffer.from(input), options(alg, privateKey));
    rows.push({alg, pub: publicKey.export({format:"jwk"}), priv: privateKey.export({format:"jwk"}),
               wire: input + "." + encode(signature)});
  }
  process.stdout.write(JSON.stringify(rows));
} else {
  for (const {alg, pub, wire, format} of JSON.parse(readFileSync(0, "utf8"))) {
    const key = createPublicKey({format:"jwk", key: pub});
    const obj = format === 2 ? JSON.parse(wire) : null;
    const [h, p, s] = obj ? [obj.protected, obj.payload, obj.signature] : wire.split(".");
    assert.equal(JSON.parse(Buffer.from(h, "base64url")).alg, alg);
    assert.deepEqual(Buffer.from(p, "base64url"), data);
    assert(verify(hash(alg), Buffer.from(h+"."+p), options(alg,key), Buffer.from(s,"base64url")));
  }
}
