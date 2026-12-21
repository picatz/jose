import { createCipheriv, createDecipheriv, createPrivateKey, generateKeyPairSync,
  privateDecrypt, publicEncrypt, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const payload = Buffer.from([0, 255, 46, 128]);
const encode = bytes => bytes.toString("base64url");
const decode = text => Buffer.from(text, "base64url");

if (process.argv[2] === "generate") {
  const keys = [];
  for (const [type, opts] of [["rsa", {modulusLength: 2048}],
    ["ec", {namedCurve: "prime256v1"}], ["x25519", {}]]) {
    const {publicKey, privateKey} = generateKeyPairSync(type, opts);
    const pair = {pub: publicKey.export({format:"jwk"}), priv: privateKey.export({format:"jwk"})};
    if (type === "rsa") {
      const header = encode(Buffer.from(JSON.stringify({alg:"RSA-OAEP-256", enc:"A256GCM"})));
      const cek = randomBytes(32);
      const iv = randomBytes(12);
      const wrapped = publicEncrypt({key: publicKey, oaepHash:"sha256"}, cek);
      const cipher = createCipheriv("aes-256-gcm", cek, iv);
      cipher.setAAD(Buffer.from(header));
      const body = Buffer.concat([cipher.update(payload), cipher.final()]);
      pair.wire = [header, ...[wrapped, iv, body, cipher.getAuthTag()].map(encode)].join(".");
    }
    keys.push(pair);
  }
  console.log(JSON.stringify(keys));
} else {
  const {priv, wire} = JSON.parse(readFileSync(0, "utf8"));
  const [header, wrapped, iv, body, tag] = wire.split(".");
  assert.deepEqual(JSON.parse(decode(header)), {alg:"RSA-OAEP-256", enc:"A256GCM"});
  const key = createPrivateKey({key:priv, format:"jwk"});
  const cek = privateDecrypt({key, oaepHash:"sha256"}, decode(wrapped));
  const cipher = createDecipheriv("aes-256-gcm", cek, decode(iv));
  cipher.setAAD(Buffer.from(header));
  cipher.setAuthTag(decode(tag));
  assert.deepEqual(Buffer.concat([cipher.update(decode(body)), cipher.final()]), payload);
}
