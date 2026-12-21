// Load the matching Go wasm_exec.js before calling createVerifier.
// module is a compiled WebAssembly.Module, shared across instances.
export async function createVerifier(module, { issuer, audience, publicKey }) {
  for (const value of [issuer, audience]) {
    if (typeof value !== "string" || !value || !value.isWellFormed()) {
      throw new TypeError("issuer and audience must be nonempty strings");
    }
  }
  if (typeof publicKey !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(publicKey)) {
    throw new TypeError("expected a base64url Ed25519 public key");
  }

  const go = new globalThis.Go();
  const instance = await WebAssembly.instantiate(module, go.importObject);
  const name = "jose_" + crypto.randomUUID();
  go.argv = ["verifier", name];
  let verify, stop, exited;
  try {
    await new Promise((resolve, reject) => {
      globalThis[name] = {
        issuer, audience, publicKey,
        ready(check, close) {
          verify = check;
          stop = close;
          resolve();
        },
      };
      exited = go.run(instance).then(() => {
        verify = stop = undefined;
        reject(new Error("verifier failed to initialize"));
      }, reject);
    });
  } finally {
    delete globalThis[name];
  }

  return {
    subject(raw) {
      if (!verify) throw new Error("verifier closed");
      if (typeof raw !== "string" || raw.length > 16384) return null;
      return verify(raw);
    },
    close() {
      const release = stop;
      verify = stop = undefined;
      release?.();
      return exited;
    },
  };
}
