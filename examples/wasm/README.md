# Verify a JWT from JavaScript

This experimental ES module wraps one Go policy. It accepts compact
bearer JWTs with type JWT, algorithm Ed25519 ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)),
a trusted issuer, the configured audience, an expiration and a nonempty
string subject. It rejects sender-constrained tokens. It returns the
subject or `null` without exposing unverified claims.

Build from this directory with Go 1.27 and test with Node 24.

```sh
out=$(mktemp -d)
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "$out/verifier.wasm" .
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" verifier.mjs "$out/"
node verifier.test.mjs "$out/wasm_exec.js" "$out/verifier.wasm"
```

Serve those three files from a trusted HTTPS origin. Use the matching
Go runtime script and serve the binary as `application/wasm`. Load
`wasm_exec.js` as a classic script before your JavaScript module.

```js
import { createVerifier } from "./verifier.mjs";

const module = await WebAssembly.compileStreaming(fetch("./verifier.wasm"));
const verifier = await createVerifier(module, {
  issuer: "https://issuer.example",
  audience: "orders",
  publicKey: trustedEd25519JWK.x,
});
try {
  const subject = verifier.subject(rawJWT);
  if (subject !== null) displayName.textContent = subject;
} finally {
  await verifier.close();
}
```

Supply the public key from trusted configuration. Never take it from
the JWT. Reuse a verifier for many calls. Each instance starts a Go
runtime and briefly uses a unique global property during startup.
Verification is synchronous. Use a worker for sustained traffic.
Close and discard retired instances on key rotation. This example
has no network refresh or revocation feed.

Treat browser checks as UI hints. The user controls the page, clock
and runtime. Verify credentials and enforce authorization on the server.
Keep private keys and refresh tokens out of the bundle.
