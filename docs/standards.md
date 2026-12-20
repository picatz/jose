# Supported profiles and limits

Use a separate verifier for each token purpose. Configure the expected issuer,
audience, algorithms, token types and keys before reading a token. Parsing
alone authenticates nothing.

| Specification | Scope and limits | Examples and tests |
| --- | --- | --- |
| JWS (7515, 7797) | Compact and JSON. Unencoded payloads require detached parsing. JSON accepts up to 16 signatures. | [Vectors](../pkg/jws/vectors_test.go) |
| JWE (7516, 7518, 8037) | Compact and JSON. See the [algorithm list](../pkg/jwe/doc.go). No compression, RSA1_5, PBES2 or AES-GCM key wrap. | [Vectors](../pkg/jwe/vectors_test.go) |
| JWK and thumbprints (7517, 7638, 8037, 9278) | [Key conversion and sets](../pkg/jwk/doc.go). Configure the key source independently of token headers. | [Cached JWKS](../pkg/jwk/jwkhttp/example_test.go), [Node.js fixtures](../pkg/node_interop_test.go) |
| JWT (7519, 8725) | Signed compact tokens. The [ID token example](../pkg/jwt/oidc_example_test.go) adds a single-client OpenID Connect policy. The application owns the login flow. | [Policy cases](../pkg/jwt/oidc_test.go), [verification](../pkg/jwt/verifier_test.go) |
| DPoP (7800, 9449) | Verify the access token before trusting its key binding. A fleet needs a shared atomic replay store. Authorization remains application policy. | [Token and resource requests](../pkg/dpop/example_test.go), [HTTP transport](../pkg/dpop/dpophttp/example_test.go) |
| Fully specified signatures (9864) | Ed25519. Legacy EdDSA also uses Ed25519. No Ed448. | [Node.js interop](../pkg/node_interop_test.go) |
| ML-DSA (9964) | ML-DSA-44, -65 and -87 with [AKP keys](../pkg/jwk/doc.go). Check token and HTTP header size limits before deployment. | [Node.js interop](../pkg/node_interop_test.go) |
| [HPKE drafts](../x/jwehpke/doc.go) | Experimental single-recipient Base mode, including post-quantum and hybrid suites. The wire format may change. | [Vectors](../x/jwehpke/vectors_test.go) |

## Reproducing the checks

Run `go test -race ./...` from the repository root for the examples, vectors
and offline fixtures. Run `(cd benchmarks && go test ./...)` for cross-library
JWT and JWE checks. The [benchmark guide](../benchmarks/README.md) describes
which operations and policies are comparable.

The [previous review](evidence/reviewed.md) covers the revision recorded there.
For a new independent review, record the commit, Go version, platform and
commands run. Include the boundary between parsing and verification, key
selection during rotation, replay store failure handling and draft suites in
the scope. Follow the [security policy](../SECURITY.md) for private reports.
