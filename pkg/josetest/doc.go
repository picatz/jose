// Package josetest provides utilities for testing code that uses JOSE.
//
// It plays the role for this module that net/http/httptest plays for
// net/http: [Key] and [Secret] make fresh keys, [Token] mints a signed JWT, and
// [JWKS] starts a server that publishes a JWK Set, so a test can exercise a
// [jwt.Verifier] or a [jwkhttp.Keys] without fixtures checked into the
// repository.
//
// Every key is generated fresh, so tests never share key material and nothing
// here is deterministic. Keys are made for tests only: RSA keys are 2048 bits
// and are generated on each call, which is slow enough that a test should
// create one and reuse it.
//
// Functions take a [testing.TB] and fail the test on error, rather than
// returning one.
//
// [jwt.Verifier]: https://pkg.go.dev/github.com/picatz/jose/pkg/jwt#Verifier
// [jwkhttp.Keys]: https://pkg.go.dev/github.com/picatz/jose/pkg/jwk/jwkhttp#Keys
package josetest
