# CEL policy for JOSE

Use [Compile](check.go) to build a reusable `jwt.ClaimCheck[T]` at startup.
The [executable examples](check_test.go) show a typed bearer verifier
and an existing CEL-Go environment. This module uses `cel.dev/cel-go`.

```go
type Claims struct {
    Tenant string `json:"tenant"`
    Scope  string `json:"scope"`
}
check, err := josecel.Compile(
    `claims.tenant == "acme" && jose.hasScope(claims.scope, "orders:read")`,
    func(c Claims) map[string]any {
        return map[string]any{"tenant": c.Tenant, "scope": c.Scope}
    },
)
```

Handle compilation errors before installing the check. Set issuer,
audience, algorithms, token purpose and keys on the Go verifier. A
`jwt.TypedVerifier` runs checks only after verification and typed decoding.
A false result wraps `ErrDenied`. A missing field, wrong type or exhausted
budget can produce `ErrEvaluation`. Both reject the token. Use
`errors.Is` and keep diagnostics internal.

Compile only trusted policy. The projection selects the data the policy
can observe. Provide bounded primitives, lists and maps. Use typed
integers for exact IDs and distinguish absent fields from zero values.
Compilation limits source to 4096 code points and parser recursion to 64.
Evaluation has a 10,000-unit CEL cost limit and checks cancellation
during comprehensions. These limits do not bound arbitrary Go callbacks
or replace service timeouts. Keep projection local and concurrency-safe.

## Extending an existing environment

Pass `josecel.Library()` to `cel.NewEnv`. The caller owns evaluation
limits and variables in that environment.

| Expression | Meaning |
| --- | --- |
| `jose.hasAudience(aud, "orders")` | Exact string or list membership, up to 256 audiences |
| `jose.hasScope(scope, "read")` | Exact RFC 6749 scope token, up to 16 KiB of scope text |
| `jose.isAsymmetricSignature("ML-DSA-65")` | Recognized asymmetric signature algorithm |
| `jose.isKeyManagement("RSA-OAEP-256")` | Recognized JWE key management algorithm |
| `jose.isContentEncryption("A256GCM")` | Recognized JWE content encryption algorithm |

Recognizing a name never conveys trust. Bind only authenticated metadata
and enforce an explicit algorithm policy before evaluating claims.
Run `go test -race ./...` and `go test -bench . -benchmem` here.
