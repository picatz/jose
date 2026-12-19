// Package dpophttp connects [DPoP] proofs to HTTP requests.
//
// # Clients
//
// Wrap an [http.RoundTripper] in a [Transport] to sign requests. Its
// AccessToken callback should select a token for the request's trusted
// destination. Leave the callback unset for token endpoint requests.
//
// Each transport has a bounded, in-memory nonce cache. Supply a [NonceStore]
// to share challenges across clients for the same issuer and key. Use
// separate stores for different tenants served at one origin.
//
// # Resource servers
//
// Read the credential with [AccessTokenFromRequest]. Validate the token
// with its issuer and obtain the expected key thumbprint. For a verified
// JWT, use [dpop.BoundThumbprint]. Pass that thumbprint and the exact
// access token to [dpop.Verifier.Verify] with the proof from [FromRequest].
//
// Construct the target URI from a configured public origin and the escaped
// request path. Configure [dpop.Verifier.Replay] across all instances
// accepting the same proof. Client nonce storage does not detect replays.
//
// [DPoP]: https://www.rfc-editor.org/rfc/rfc9449.html
package dpophttp
