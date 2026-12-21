import { createRequire } from "node:module";
const native = createRequire(import.meta.url)("../build/jose.node");

export function createVerifier(publicKey, issuer, audience) {
  if (!(publicKey instanceof Uint8Array) || publicKey.byteLength !== 32)
    throw new TypeError("expected raw Ed25519 public key");
  for (const s of [issuer, audience]) {
    if (typeof s !== "string" || !s || !s.isWellFormed() || s.length > 16384)
      throw new TypeError("invalid issuer or audience");
  }
  let handle = native.create(Buffer.from(publicKey), Buffer.from(issuer), Buffer.from(audience));
  return {
    subject(token) {
      if (!handle) throw new Error("verifier closed");
      if (typeof token !== "string" || !token || token.length > 16384) return null;
      return native.subject(handle, Buffer.from(token));
    },
    close() {
      if (handle) native.close(handle);
      handle = undefined;
    },
  };
}
