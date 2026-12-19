// Package jwkhttp fetches JWK Sets over HTTP, such as an OpenID Connect
// provider's jwks_uri, and serves them to a [jwt.Verifier] as a
// [jwt.KeySource].
//
// It is separate from [jwk] so that programs which only parse and use keys
// do not link an HTTP client. Fetch keys only from URLs you configured
// yourself: this package never follows a "jku" or "x5u" header from a token
// you are about to verify (RFC 8725 §3.10).
//
// https://www.rfc-editor.org/rfc/rfc8725.html#section-3.10
package jwkhttp
