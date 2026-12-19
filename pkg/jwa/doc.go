// Package jwa defines the [JSON Web Algorithms] used by JOSE.
//
// [ForKey] selects a conventional signing algorithm for a key.
// [IsAsymmetricSignature] reports which asymmetric signature algorithms
// this build implements. Verifiers should accept only the algorithms
// selected by their application.
//
// # Post-quantum signatures
//
// [MLDSA44], [MLDSA65] and [MLDSA87] identify the three parameter sets
// in [RFC 9964]. Signing and verification require Go 1.27 or later with
// an ML-DSA capable cryptographic module.
//
// [JSON Web Algorithms]: https://www.rfc-editor.org/rfc/rfc7518.html
// [RFC 9964]: https://www.rfc-editor.org/rfc/rfc9964.html#section-5
package jwa
