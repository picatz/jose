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
| OAuth JWT access tokens (9068) | Opt in with `Verifier.RequireAccessToken`. Signed compact tokens only. Scope authorization and sender binding belong to the resource server. | [Example](../pkg/jwt/lifetime_test.go), [profile tests](../pkg/jwt/access_test.go) |
| DPoP (7800, 9449) | Verify the access token before trusting its key binding. A fleet needs a shared atomic replay store. Authorization remains application policy. | [Token and resource requests](../pkg/dpop/example_test.go), [HTTP transport](../pkg/dpop/dpophttp/example_test.go) |
| Fully specified signatures (9864) | Ed25519. Legacy EdDSA also uses Ed25519. No Ed448. | [Node.js interop](../pkg/node_interop_test.go) |
| ML-DSA (9964) | ML-DSA-44, -65 and -87 with [AKP keys](../pkg/jwk/doc.go). Check token and HTTP header size limits before deployment. | [Node.js interop](../pkg/node_interop_test.go) |
| [HPKE drafts](../x/jwehpke/doc.go) | Experimental single-recipient Base mode, including post-quantum and hybrid suites. The wire format may change. | [Vectors](../x/jwehpke/vectors_test.go) |

## Post-quantum interoperability

[The JOSE registry](https://www.iana.org/assignments/jose/jose.xhtml)
lists ML-DSA-44, -65 and -87 under RFC 9964. A DPoP proof carries both a
public key and a signature. The [Node.js fixtures](../pkg/testdata/node/vectors.json)
produce proofs of 5,893, 8,216 and 11,111 bytes respectively. Actual
lengths vary with claims and headers. Set a finite proof limit and account for the
access token and other headers at each HTTP hop.

The [HPKE vectors](../x/jwehpke/vectors_test.go) cover
[hpke-encrypt-22](https://www.ietf.org/archive/id/draft-ietf-jose-hpke-encrypt-22.html)
and [hpke-pq-pqt-02](https://www.ietf.org/archive/id/draft-ietf-jose-hpke-pq-pqt-02.html).
HPKE-8, -9 and -10 combine ML-KEM with P-256, X25519 and P-384 respectively.
HPKE-12 and -13 use ML-KEM alone. These suites encrypt messages.

[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) specifies composite
ML-DSA for X.509. Its [JOSE binding](https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html)
is still a draft. This module does not implement it ([issue 39](https://github.com/picatz/jose/issues/39)).
Do not substitute two signatures in a JSON JWS. [JSON.Verify](../pkg/jws/json.go)
can succeed with just one valid signature.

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

## Live signature interoperability

Run `go test -count=1 -tags=interop -run TestAccessTokenPeers ./pkg` from the
repository root. Select a single runtime with, for example,
`-run TestAccessTokenPeers/Python`.

| Peer | Signature | Tested with |
| --- | --- | --- |
| Java | RS256 | OpenJDK 21 with source-file support |
| Node | Ed25519 | Node.js 24 |
| Python | ML-DSA-65 | Python 3 with cryptography 50 |

Each [peer](../pkg/testdata/peers) verifies a compact signature, generates
a fresh key and signs the same claims with the full media type. Go checks
the returned JWT against the signed RFC 9068 profile at a fixed time.
Each peer must also reject a changed signature without producing a token.
Go checks that the claims are byte-for-byte identical and that the original
key cannot verify the response.

The subprocesses exchange public keys and synthetic tokens on standard
input and output. These tests exercise signature formats and Go claim
validation. They do not test a complete OAuth exchange.
