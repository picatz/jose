// Package header represents JOSE header parameters for [JWS] and [JWE].
//
// [Parameters] maps names such as [Algorithm] and [KeyID] to their JSON
// values. Use [Parameters.Algorithm] for the algorithm identifier and
// [Get] for a value of a specific Go type.
//
// Treat a received header as untrusted until verification succeeds.
// Choose allowed algorithms and key sources independently of the header.
//
// [JWS]: https://www.rfc-editor.org/rfc/rfc7515.html#section-4
// [JWE]: https://www.rfc-editor.org/rfc/rfc7516.html#section-4
package header
