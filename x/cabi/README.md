# Experimental C ABI v1

Build a Linux shared library from this directory with Go 1.27, cgo,
make and a C17 compiler. The root Go module has no dependency on cgo.

```sh
make lib      # build/libjose.so
make test     # C17 tests with fresh Node-signed fixtures
make race     # Go race detector, concurrent C callers
make sanitize # address sanitizer plus C undefined behavior checks
```

Use Node 22+ for the tests. The race target links the same exports
as a static archive to avoid conflicts with the race detector's shadow
memory. The sanitizer target exercises the shared library. Rebuild
with `make lib` after instrumented tests. Compile against
[include/jose.h](include/jose.h), the hand-written public header.
The cgo build checks its declarations against the exported functions.
Only the three `jose_v1_` functions are supported. Incompatible changes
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

## Benchmarks

Run `make bench` on an idle Linux host. The [C harness](tests/bench.c)
measures 10,000 create/close pairs after initialization, then 10,000
verifications per case from one and four pthreads sharing a handle.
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
