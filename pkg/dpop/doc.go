// Package dpop implements OAuth 2.0 Demonstrating Proof of Possession
// (DPoP) as defined in RFC 9449.
//
// A DPoP proof is a short-lived JWT, signed by a key the client holds, that
// binds one HTTP request (method and target URI) to that key. Servers bind
// access tokens and authorization codes to the key's JWK Thumbprint ("jkt"),
// so a stolen token is useless without the private key.
//
// The package has three parts:
//
//   - [Signer] mints proofs with any [crypto.Signer], so the proof key can
//     live in hardware (PIV, TPM, Secure Enclave) and never be exported.
//   - [Verifier] checks a proof against a request, following every step of
//     RFC 9449 §4.3, with optional nonce (§8, §9) and replay (§11.1) checks.
//   - Package [github.com/picatz/jose/pkg/dpop/dpophttp] connects both to
//     net/http: a client Transport that attaches proofs and retries once
//     when a server asks for a fresh nonce, and server request helpers.
//
// This package does not import net/http.
//
// # What DPoP does not do
//
// A proof covers the method and the target URI without its query or
// fragment. It does not sign headers, the query or the body, does not
// authenticate the client to the authorization server, and is not a
// substitute for TLS (RFC 9449 §11). A verified proof shows possession of a
// key; whether that key may act is the caller's authorization decision.
package dpop
