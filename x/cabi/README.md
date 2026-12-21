# Experimental C ABI v1

Build from this directory with Go 1.27, cgo and a C17 compiler. The root Go module has no dependency on cgo.

Run `bash native.sh` on Linux, macOS or Windows (Git Bash). This builds
the shared library, runs C and Python interoperability tests and measures
verification from native threads. Install Node 24.22+ and Python 3.10+
for the test clients. The host toolchain and clients must have matching
architectures.

| Platform | Toolchain | Output |
| --- | --- | --- |
| Linux | GCC or Clang | `build/libjose.so` |
| macOS | Xcode Command Line Tools | `build/libjose.dylib` |
| Windows | MinGW-w64 GCC on PATH | `build/jose.dll` |

Link against the shared library alongside the [public header](include/jose.h).
Use a trusted installation path for the library and its dependencies.
The additional Make targets below are for Linux.

```sh
make lib      # build/libjose.so
make test     # C17 tests with fresh Node-signed fixtures
make race     # Go race detector, concurrent C callers
make sanitize # address sanitizer plus C undefined behavior checks
```

Use Node 24.22+ for the tests. The race target links the same exports
as a static archive to avoid conflicts with the race detector's shadow
memory. The sanitizer target exercises the shared library. Rebuild
with `make lib` after instrumented tests. Compile against
[include/jose.h](include/jose.h), the hand-written public header.
The cgo build checks its declarations against the exported functions.
Only the `jose_v1_` functions are supported. Incompatible changes
require a new symbol prefix. This is an experiment without a release
or a binary compatibility guarantee.

## Verify a subject

```c
#include "jose.h"
#include <stdio.h>

int example(const uint8_t key[32], const uint8_t *jwt, size_t len) {
    static const uint8_t issuer[] = "https://issuer.example";
    static const uint8_t audience[] = "orders";
    jose_v1_handle h = jose_v1_new(key, 32, issuer, sizeof issuer - 1,
                                  audience, sizeof audience - 1);
    if (h <= 0) return (int)h;

    uint8_t sub[JOSE_V1_MAX_BYTES];
    int32_t n = jose_v1_subject(h, jwt, len, sub, sizeof sub);
    jose_v1_close(h);
    if (n <= 0) return n;
    return fwrite(sub, 1, (size_t)n, stdout) == (size_t)n ? 0 : 1;
}
```

Reuse one handle per policy. Configure a trusted raw Ed25519 public key,
issuer and audience. Never derive them from the JWT. The verifier accepts
compact signed bearer JWTs with the fully specified Ed25519 algorithm
([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)), JWT type,
matching issuer and audience, expiration and a nonempty string subject.
It uses the Go verifier's 30-second clock skew and rejects confirmation
claims. Treat the subject as data scoped to the issuer. Applications
still enforce authorization, replay and revocation policy.

Use `jose_v1_claims` to receive the signed JSON object after the same
bearer checks, including the current key snapshot and revocations.
Unlike `jose_v1_subject`, this allows a missing subject. Require the
claims your application needs. Decode numbers without losing precision.
The [C test](tests/verify.c) checks an integer above 2⁵³ byte for byte.

## Pin an algorithm and a public key set

Use `jose_v1_new_jwks` with an independently configured algorithm, a
trusted UTF-8 JSON JWK Set, issuer and audience. The original
`jose_v1_new` continues to accept only a raw Ed25519 key.

| Algorithm | Public JWK |
| --- | --- |
| Ed25519 | OKP, Ed25519 |
| ES256, ES384, ES512 | EC, respectively P-256, P-384, P-521 |
| PS256, PS384, PS512, RS256, RS384, RS512 | RSA, 2048–8192 bits |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | AKP with matching alg and pub ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) |

Each handle accepts exactly one algorithm. Supply 1–8 public verification
keys with distinct nonempty IDs, up to 64 KiB of JSON. Filter larger or
mixed issuer sets in the trusted host. An incompatible key rejects the
whole set. A token without a kid can try all configured keys. Keep
different token purposes and issuers on separate handles.

## Host-managed key sources

Use `jose_v1_new_source` when the host owns discovery, refresh and
revocation. Pin the algorithm, issuer and audience at construction.
The verifier returns `JOSE_V1_UNAVAILABLE` until the first snapshot.

1. Authenticate the complete set, revision and deadline in the host.
   Publish with `jose_v1_publish`. Revisions increase strictly per handle.
   The exclusive deadline uses Unix seconds without JWT clock skew.
   Verify the host clock. A lookup starting at or after expiry fails closed.
2. Publish both keys before switching signers. Remove the old key after
   its tokens expire. A valid empty keys array withdraws all trust.
   Malformed, expired or out-of-order updates leave the last snapshot
   intact with its original deadline. `JOSE_V1_STALE` indicates an
   expired update or a revision that did not advance.
3. For immediate withdrawal call `jose_v1_revoke_key` with a trusted
   base64url SHA-256 JWK thumbprint. The block covers every kid alias
   and future updates for the life of the handle. Only an authorized
   publisher may add blocks. Each distinct block consumes memory until
   close. Persist blocks and the revision floor outside the process
   and restore them before enabling traffic on a new replica.

Writers wait for current verification on that handle to finish. They
cannot recall results already returned. Distribute and acknowledge
updates across replicas. Refresh failures must never extend deadlines.
See the [C lifecycle test](tests/verify.c) and [rotation guide](../../docs/rotation.md).

## Benchmarks

Run `make bench` on an idle Linux host. The [C harness](tests/bench.c)
reports 500 warm verifications per algorithm using the C clock (elapsed time on Windows, CPU time on Unix),
then measures 10,000 create/close pairs after initialization and 10,000
verifications per case from one and four host threads sharing a handle.
It uses a monotonic clock, excludes thread creation and includes the
start barrier and joins. The invalid case changes a signature byte
while retaining a well-formed compact JWT.

The [Go baseline](benchmark_test.go) uses the same public key and
valid token with a preconfigured typed verifier. Both programs use
GOMAXPROCS=4. Only the Go benchmark reports allocations. The C path
also crosses the ABI, copies input, looks up the handle and writes
output. Compare repeated runs on the same machine. Parallel ns/op
measures aggregate throughput, not per-request latency.

## Ownership and concurrency

- Tokens, issuer and audience are limited to 16 KiB each. Text fields use
  UTF-8 without embedded NUL. The returned count is in bytes. Output has
  no terminator. Read it only on a positive result. Use the negative error
  constants in the header. Only JOSE_V1_REJECTED denotes invalid credentials.
- The constructor copies its inputs. No Go address or allocation is
  handed to the caller. Provide live readable input buffers and a disjoint
  writable output buffer with accurate lengths. A native library cannot
  validate arbitrary addresses or protect against concurrent mutation.
- Handles are process-local integers, never reused within an instance.
  They are identifiers, not capabilities. Close exactly once. Concurrent
  calls take a reference before dropping the registry lock. Close prevents
  future lookups but does not cancel acquired calls. Drain those calls
  before completing an emergency key withdrawal.
- Keep the Go shared library loaded for the process lifetime. Initialize
  in each worker after spawning. Do not fork a running Go runtime and
  continue using it in the child. Use a fresh process image.

## Language examples

Run `make clients` for all five non-C clients or choose one target.
Each target loads the same shared library and generates new Ed25519
fixtures with Node. No package registry or real credentials are needed.

| Target | Client | Handle lifetime |
| --- | --- | --- |
| `make test` | [C17](tests/verify.c) | Explicit close after use |
| `make python` | [Python 3.10+ ctypes](clients/python_example.py) | Context manager |
| `make node` | [JavaScript](clients/verifier.mjs) and [TypeScript](clients/verify.mts) via [Node-API](clients/addon.c) | Explicit close in a finally block |
| `make rust` | [Rust 2024](clients/verify.rs) | Single owner with Drop |
| `make swift` | [Swift 6](clients/verify.swift) via a [Clang module](include/module.modulemap) | ARC and deinit |

The Node target needs the Node headers and TypeScript 5.9+ on PATH.
Set NODE_INCLUDE to the directory containing node_api.h if needed.
It compiles and runs the typed client alongside the JavaScript tests.
Use the [WebAssembly example](../../examples/wasm) for browsers.

The wrappers distinguish rejected credentials from configuration and
lifecycle errors. Each concurrent invocation owns its output storage.
Native calls are synchronous. Move sustained work off the event loop.
These are source examples for trusted hosts, not published packages.

## Public keys and arbitrary signed payloads

`jose_v1_jwk_public` validates a private JWK and exports only the required
public members. Configure use, ID and algorithm separately. AKP includes
its required algorithm. `jose_v1_jwk_thumbprint` accepts a public JWK
and returns its 43-byte base64url SHA-256 thumbprint for revocation.

Use `jose_v1_jws_sign` and `jose_v1_jws_verify` for binary data. Set
`alg` once on the trusted asymmetric JWK. If present, `use` must be
`sig` and `key_ops` must list just the requested operation. Select
`JOSE_V1_COMPACT` or `JOSE_V1_JSON`. JSON signing emits flattened JWS.
JSON verification accepts flattened or general syntax and requires a
valid signature with the pinned, protected algorithm. It does not
require all signatures to verify. Unprotected headers convey no trust.

Use a separate key for each purpose. A valid JWS proves integrity only.
For bearer credentials use the JWT verifier to check issuer, audience,
expiration and token purpose. Never authorize a request by decoding
arbitrary JWS payload bytes.

Binary calls return a nonnegative byte count, including zero on success
with an empty payload. Use a buffer up to 1 MiB for payloads or 2 MiB
for serialized messages, and up to 64 KiB for keys. Negative results
leave output untouched. Private key JSON must come from a trusted host.
The Go runtime may retain copies in managed memory. Keep hardware keys
in their provider and use the Go signer interface when export is forbidden.

See the [ctypes examples](tests/signatures.py) for two-way interoperation
with Node, including [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)
ML-DSA. All test keys are ephemeral.

## Encrypt for one recipient

Use `jose_v1_jwe_encrypt` with the recipient's trusted public JWK and
`jose_v1_jwe_decrypt` with their private JWK. Use separate keys for
signing. Pin `alg` on the key to RSA-OAEP-256, ECDH-ES or ECDH-ES with
A128KW, A192KW or A256KW. If present, `use` must be `enc` and `key_ops`
must contain only the applicable operation (`wrapKey` or `unwrapKey`
for RSA, `deriveKey` for ECDH). Content encryption is always A256GCM.

Compact JWE requires absent external data (`NULL, 0`). JSON encryption
produces flattened JWE. Pass the expected additional authenticated data
(up to 16 KiB) independently to decryption. A non-null pointer with
length zero means explicitly empty data. This data is visible on the wire.
Both algorithms must appear in the protected header.

Anyone with the public key can encrypt. To authenticate the sender,
verify a signed inner message under a separate trust policy before
acting on the plaintext. See the [Python example](tests/encryption.py).
