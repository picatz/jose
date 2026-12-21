// Package jwkhttp fetches JWK Sets over HTTP, such as an OpenID Connect
// provider's jwks_uri, and serves them to a [jwt.Verifier] as a
// [jwt.KeySource].
//
// It is separate from [jwk] so that programs which only parse and use keys
// do not link an HTTP client. Fetch keys only from URLs you configured
// yourself: this package never follows a "jku" or "x5u" header from a token
// you are about to verify (RFC 8725 §3.10).
//
// # Rotation
//
// Share one [Keys] per trusted issuer. Publish a replacement key with a
// fresh key ID before signing with it. Keep the old public key available
// until outstanding tokens expire, including clock skew.
//
// For urgent removal, notify each verifier after updating the issuer.
// [Keys.Invalidate] drops the local cache. Empty or malformed sets are
// refresh failures. Set MaxStale to a negative duration to disable stale
// serving on failure. This still allows cached keys until their TTL.
//
// https://www.rfc-editor.org/rfc/rfc8725.html#section-3.10
package jwkhttp
