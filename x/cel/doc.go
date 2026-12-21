// Package josecel provides CEL helpers for JOSE metadata and verified JWT
// claims. [Library] extends an existing CEL environment. [Compile] builds
// a reusable [jwt.ClaimCheck] from trusted application policy.
//
// Verify the signature, token purpose, issuer, audience and times in Go.
// Supply only the claims needed by the policy. No function in this library
// fetches keys or treats a parsed token as evidence of authentication.
//
// [jwt.ClaimCheck]: https://pkg.go.dev/github.com/picatz/jose/pkg/jwt#ClaimCheck
package josecel
