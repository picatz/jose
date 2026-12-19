// Package jwthttp carries JWTs in HTTP Authorization headers as bearer
// tokens (RFC 6750 §2.1). It is separate from package jwt so that programs
// that only sign and verify tokens link no HTTP code.
//
// https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1
package jwthttp
