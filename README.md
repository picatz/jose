# JOSE

[![Go Reference](https://pkg.go.dev/badge/github.com/picatz/jose.svg)](https://pkg.go.dev/github.com/picatz/jose)
[![Test](https://github.com/picatz/jose/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/picatz/jose/actions/workflows/test.yml)
[![Scan](https://github.com/picatz/jose/actions/workflows/scan.yml/badge.svg?branch=main)](https://github.com/picatz/jose/actions/workflows/scan.yml)
[![Go version](https://img.shields.io/github/go-mod/go-version/picatz/jose)](go.mod)
[![License: MPL 2.0](https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg)](LICENSE)

A JOSE toolkit for Go that is secure by default, built on the standard
library alone, and organized around the RFCs: JWS, JWE, JWK and JWT
([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html),
[7516](https://www.rfc-editor.org/rfc/rfc7516.html),
[7517](https://www.rfc-editor.org/rfc/rfc7517.html),
[7519](https://www.rfc-editor.org/rfc/rfc7519.html)), the
[RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) best current practices,
DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html)), and
attenuation chains built from them. A verifier takes the algorithm from your
allowlist and never from the token, refuses `alg: none`, and checks issuer,
audience and expiry unless you waive them by name. Package documentation cites
the RFC section behind each behaviour.

## Install

Requires Go 1.27 or later with the default JSON v2 support enabled.

```console
$ go get github.com/picatz/jose@latest
```

There are no dependencies beyond the Go standard library.

## Quickstart

Save this program as `main.go` in a Go module after installing the package.
Run `go run main.go` to sign a short-lived JWT, verify it, and print `alice`.

```go
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

func main() {
	const (
		issuer   = "https://issuer.example"
		audience = "https://api.example"
		keyID    = "key-1"
	)

	// The issuer keeps the private key.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	token, err := jwt.New(
		header.Parameters{header.Algorithm: jwa.Ed25519, header.KeyID: keyID},
		jwt.ClaimsSet{
			jwt.Issuer:         issuer,
			jwt.Audience:       audience,
			jwt.Subject:        "alice",
			jwt.ExpirationTime: time.Now().Add(5 * time.Minute),
		},
		private,
	)
	if err != nil {
		log.Fatal(err)
	}

	// The API uses its own trusted key and verification policy.
	verifier := jwt.Verifier{
		Keys:       jwt.Keys{{ID: keyID, Algorithm: jwa.Ed25519, Public: public}},
		Algorithms: []jwa.Algorithm{jwa.Ed25519},
		Issuer:     issuer,
		Audience:   audience,
	}
	verified, err := verifier.Verify(context.Background(), token.String())
	if err != nil {
		log.Fatal(err)
	}
	subject, err := jwt.Get[string](verified.Claims, jwt.Subject)
	if err != nil {
		log.Fatal(err)
	}
	if subject == "" {
		log.Fatal("empty subject")
	}
	fmt.Println(subject)
}
```

The demo generates a fresh key on each run. In a service, load the issuer's
signing key once and reuse the verifier. Set its issuer, audience, algorithms
and key source from trusted configuration. Check application requirements
such as a nonempty subject after verification.

For optional claims, use `errors.Is(err, jwt.ErrClaimNotFound)` to handle
an absent value. A JSON null or a value of the wrong type matches
`jwt.ErrClaims`. To read all audiences after verification, use
`verified.Claims.Audiences()`. It handles both the string and array forms
of `aud`. Keep `Verifier.Audience` set to check that the token is for you.

For a remote issuer, set `Keys` to
`&jwkhttp.Keys{URL: "https://issuer.example/jwks"}` from
[`pkg/jwk/jwkhttp`](pkg/jwk/jwkhttp/example_test.go). Keep the algorithm
allowlist and use a configured URL. See the [HTTP example](examples/http)
for request handling.

For new Ed25519 deployments, select `jwa.Ed25519` explicitly on both sides.
Existing `jwa.EdDSA` tokens, `jwa.ForKey` and the default verifier lists retain
their previous behavior. The names are distinct on the wire. During migration,
bind each key to its intended identifier with the JWK `alg` or `jwt.Key.Algorithm`.

For [typed application claims](pkg/jwt/typed_test.go), use
`jwt.VerifyAs[Claims](ctx, &verifier, raw)` with explicit JSON tags.
Check required fields and authorization rules after verification. Use
`jwt.AudienceList` for an `aud` field that can hold one or several audiences.
For reusable requirements, [compose checks](pkg/jwt/checks_test.go) with
`jwt.TypedVerifier[Claims]`. A failed check returns no claims.

For short-lived credentials, set `Verifier.MaxLifetime` to bound the
signed interval from issuance to expiry. Clock skew still applies when
checking the current time. Use separate verifiers for [OIDC ID tokens](pkg/jwt/oidc_example_test.go)
and [JWT access tokens](pkg/jwt/lifetime_test.go), each with its own
audience, type and application checks.
Use `jws.New` to sign an explicit `at+jwt` payload. `jwt.New` requires `JWT`.

For HTTP servers, [`jwthttp.RequireBearer`](pkg/jwt/jwthttp/handler_test.go)
passes verified claims directly to a handler. It rejects tokens carrying `cnf`.
Check resource permissions in the handler.
When a required service is down, [wrap `jwt.ErrCheckUnavailable`](pkg/jwt/checks_test.go)
to fail closed with HTTP 503 without asking clients to refresh valid credentials.

On the client, [`jwthttp.Transport`](pkg/jwt/jwthttp/transport_test.go) calls
your access token source only for an exact HTTPS host, including its port.
Use a dedicated client for that service and a separate one for token refresh.
A 401 is returned to the caller without replaying the request.
If your provider does not cache access tokens, use a separate
[`jwthttp.TokenCache`](pkg/jwt/jwthttp/cache_test.go) per identity, audience
and scope. Supply the expiry from the trusted token response. The refresh
callback owns any refresh token storage and rotation.
For long-running calls, [`cache.TokenWithExpiry(ctx)`](pkg/jwt/jwthttp/cache_test.go)
returns the credential and its expiry together. Set `RefreshBefore` to
reserve time for reconnecting before expiry.
Use [`cache.Transport(host, base)`](pkg/jwt/jwthttp/renew_test.go) to drop
a rejected token on a 401 Bearer `invalid_token` challenge. The next request
refreshes it. A generic 401 or a 403 leaves the cache alone.

See the [protocol examples](examples/interop) for Connect and gRPC clients,
[grpc-go interceptors](examples/interop/grpc.go), and RPC error
handling over TLS. Pass all Authorization values to
[`jwthttp.VerifyAuthorization`](pkg/jwt/jwthttp/handler_test.go). The examples use
a separate module so applications can choose their own dependencies.

## WebAssembly

The root module builds for `js/wasm` and `wasip1/wasm` with Go 1.27.
CI runs offline examples for JWA, JWK, JWS, JWE, JWT, DPoP and experimental
HPKE, plus typed JWT tests on both targets under Node. To try JWT verification
with Go's JavaScript runner and Node installed, run

```sh
GOOS=js GOARCH=wasm go test -exec="$(go env GOROOT)/lib/wasm/go_js_wasm_exec" \
  -run '^TestTypedVerifier$' ./pkg/jwt
```

In a browser, use the matching Go toolchain's `lib/wasm/wasm_exec.js` and
a secure context with Web Crypto. Keep signing keys and refresh credentials
out of distributed modules. Browser-side validation cannot authorize access
to a server resource. Verify again on the server. Network access depends on
the host, including browser Fetch and CORS rules or WASI capabilities.

## Post-quantum signatures

See the [runnable JWT example](pkg/jwt/example_mldsa_test.go) for Go 1.27
or later with [crypto/mldsa](https://pkg.go.dev/crypto/mldsa).
For an ML-DSA-44 JWT, generate the issuer key once with
`private, err := mldsa.GenerateKey(mldsa.MLDSA44())` and check the error.
In the Quickstart, replace the key generation step, set `public := private.PublicKey()`,
and replace every `jwa.Ed25519` with `jwa.MLDSA44`. The same pattern works with `jwa.MLDSA65` and `jwa.MLDSA87`.
Upgrading Go leaves the default algorithm lists unchanged.

Publish only the result of `jwk.PublicValue(private)`. Its `AKP` key
contains `alg` and `pub`. A private JWK also contains `priv`, the 32-byte
seed, which must stay secret. Go versions before 1.27 and builds pinned
to the v1.0.0 Go FIPS module skip ML-DSA public keys in mixed sets and
cannot sign or verify with them.

Check transport limits before deploying. The ML-DSA-87 signature alone
takes 6,170 base64url characters, before the header and claims. DPoP embeds
the public key as well. ML-DSA-87 proofs exceed the default 8 KiB
`dpop.Verifier.MaxSize`, and ML-DSA-65 proofs can exceed it depending on
the URI and claims. Set a bounded limit appropriate for your deployment.

An algorithm allowlist accepts any listed algorithm. Likewise,
`jws.JSON.Verify` returns on the first valid signature. Neither requires
both a classical and a post-quantum signature.

## Packages

| Package | What it does |
| --- | --- |
| [`jwt`](https://pkg.go.dev/github.com/picatz/jose/pkg/jwt) | Mint, decode and verify JSON Web Tokens; `Verifier` enforces algorithm allow-lists, `typ` and claim checks |
| [`jwt/jwthttp`](https://pkg.go.dev/github.com/picatz/jose/pkg/jwt/jwthttp) | Verify bearer tokens and pass typed claims to HTTP handlers |
| [`jws`](https://pkg.go.dev/github.com/picatz/jose/pkg/jws) | Sign and verify JWS with any `crypto.Signer`, compact or JSON (general and flattened), with detached and unencoded (RFC 7797) payloads |
| [`jwe`](https://pkg.go.dev/github.com/picatz/jose/pkg/jwe) | Encrypt and decrypt compact and JSON (general/flattened, multi-recipient) JWE: ECDH-ES, RSA-OAEP, AES key wrap, `dir`; GCM and CBC-HS; `Decrypter` carries the key and policy |
| [`jwk`](https://pkg.go.dev/github.com/picatz/jose/pkg/jwk) | Parse and emit JWKs and JWK Sets strictly; [`thumbprint`](https://pkg.go.dev/github.com/picatz/jose/pkg/jwk/thumbprint) computes RFC 7638 thumbprints and RFC 9278 URIs |
| [`jwk/jwkhttp`](https://pkg.go.dev/github.com/picatz/jose/pkg/jwk/jwkhttp) | A `jwt.KeySource` that fetches and caches a JWK Set from a configured HTTPS URL (HTTP allowed on loopback) |
| [`dpop`](https://pkg.go.dev/github.com/picatz/jose/pkg/dpop) | Mint DPoP proofs and verify them, with replay, nonce and token binding checks |
| [`dpop/dpophttp`](https://pkg.go.dev/github.com/picatz/jose/pkg/dpop/dpophttp) | An `http.RoundTripper` that adds proofs and retries on `use_dpop_nonce`, and server helpers |
| [`jwtchain`](https://pkg.go.dev/github.com/picatz/jose/pkg/jwtchain) | Attenuation chains: capability tokens any holder can narrow offline (fewer audiences and scopes, sooner expiry, caveats, a new holder key), linked by digest or embedded, verified back to the issuer, and re-issued with RFC 8693 `act` lineage |
| [`ni`](https://pkg.go.dev/github.com/picatz/jose/pkg/ni) | Named Information URIs (RFC 6920), digests that name content, such as one token referring to another |
| [`jwa`](https://pkg.go.dev/github.com/picatz/jose/pkg/jwa), [`header`](https://pkg.go.dev/github.com/picatz/jose/pkg/header) | Algorithm identifiers and header parameters |
| [`josetest`](https://pkg.go.dev/github.com/picatz/jose/pkg/josetest) | Test helpers in the spirit of `httptest`: fresh keys, signed tokens and a JWKS server |

The experimental [`x/jwehpke`](x/jwehpke) package supports
single-recipient HPKE encryption. Its draft wire format and API may change.

The core JOSE packages work offline without importing `net/http`. Asymmetric signing accepts any `crypto.Signer`, so keys held in
hardware (PIV, TPM, Secure Enclave) or a remote KMS sign like in-memory keys;
JWE decryption accepts `jwe.KeyAgreement` and `crypto.Decrypter` likewise.

## Optional Go tooling

[**josevet**](tools) flags discarded verification errors, conflicting
JWT settings and type assertions that can panic. It also suggests named
constants for JOSE keys. It lives in a separate Go module and works
with `go vet -vettool`.

## Security defaults

- The algorithm comes from an allowlist, never from the token alone; `none` is never accepted and `jwt.New` will not mint it.
- HMAC is off unless listed, so a public key cannot be replayed as a secret.
- `iss`, `aud` and `exp` are required unless waived by name (`AnyIssuer`, `AnyAudience`, `AllowNoExpiry`); `typ` is checked.
- `crit` is limited to what you list; `b64` is refused in JWTs.
- Token size, key trials, RSA modulus size (8192 bits) and chain length are all bounded.
- Encodings are canonical and strict: no padding, duplicate members or trailing data.
- JWE failures return one error, so decryption is no oracle; RSA1_5, PBES2 and `zip` are not implemented.
- Key sets are fetched only from URLs you configure (https, or loopback http), never from `jku` or `x5u`, with a 1 MiB cap, no https-to-http redirect, and a fetch that never blocks verifiers of cached keys.
- JWK Sets that publish private or symmetric keys are refused.
- JWE and JWS JSON serializations carry at most 16 recipients or signatures.
- FIPS 140-only mode (`GODEBUG=fips140=only`) is not supported: JWE needs
  AES-GCM with a caller-chosen IV, which that mode refuses.

## Stability

The [October 2026 review](docs/evidence/reviewed.md) covers the recorded
revision. It includes a second-reader security review, fuzz tests and an
independent run from a fresh clone. Later changes are outside that review. The module remains untagged.

See [SECURITY.md](SECURITY.md) to report a vulnerability and
[CHANGELOG.md](CHANGELOG.md) for every API change.

## RFCs

See [supported profiles and limits](docs/standards.md) for test vectors,
interoperability coverage and runnable [ID token](pkg/jwt/oidc_example_test.go)
and [DPoP resource server](pkg/dpop/example_test.go) examples.

- [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515) (**JWS**) JSON Web Signature
- [RFC 7516](https://datatracker.ietf.org/doc/html/rfc7516) (**JWE**) JSON Web Encryption
- [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517) (**JWK**) JSON Web Key
- [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518) (**JWA**) JSON Web Algorithms
- [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519) (**JWT**) JSON Web Token
- [RFC 6750](https://datatracker.ietf.org/doc/html/rfc6750) Bearer Token Usage
- [RFC 6920](https://datatracker.ietf.org/doc/html/rfc6920) Naming Things with Hashes (`ni` URIs)
- [RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638) JSON Web Key (JWK) Thumbprint
- [RFC 7797](https://datatracker.ietf.org/doc/html/rfc7797) JWS Unencoded Payload Option
- [RFC 7800](https://datatracker.ietf.org/doc/html/rfc7800) Proof-of-Possession Key Semantics for JWTs (`cnf`)
- [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) Fully specified Ed25519 signatures (Ed448 is unsupported)
- [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037) (**OKP**) Ed25519 signatures and X25519 key agreement
- [RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693) OAuth 2.0 Token Exchange (`act` and `may_act`)
- [RFC 8725](https://datatracker.ietf.org/doc/html/rfc8725) JWT Best Current Practices
- [RFC 9278](https://datatracker.ietf.org/doc/html/rfc9278) JWK Thumbprint URI
- [RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449) (**DPoP**) OAuth 2.0 Demonstrating Proof of Possession
- [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) ML-DSA signatures and Algorithm Key Pairs (AKP)

## History

[JOSE](https://datatracker.ietf.org/wg/jose/documents/) was developed by an IETF [working group](https://www.ietf.org/how/wgs/), 
 started in 2011. The group set out to develop a [JSON](https://datatracker.ietf.org/doc/html/rfc4627) syntax that could be 
used by applications to describe "secure data objects". It has become a well-known, standardized mechanism for integrity protection 
and encryption, as well as the format for keys and algorithm identifiers to support interoperability of security services for 
protocols that use JSON.
