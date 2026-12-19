// Package ni names content by its digest using the "ni" URI scheme
// defined in [RFC 6920]. For example, the SHA-256 name of "Hello World!" is
//
//	ni:///sha-256;f4OxZX_x_FO5LcGBSKHWXfwtSx-j1ncoSt3SABJtkGk
//
// Use [Sum] to name a byte sequence. To check content against a trusted
// name, call [Parse] and then [URI.Matches]. A match establishes that the
// content has the expected digest. It does not authenticate the URI or its
// authority. Package [github.com/picatz/jose/pkg/jwtchain] uses these
// digests to bind each signed link to its parent.
//
// # Supported names
//
// [AlgorithmName] maps SHA-256, SHA-384, SHA-512 and their SHA-3
// counterparts to [registry names]. Only full-length digests are accepted.
// [Parse] rejects truncated hashes, query strings and fragments.
//
// [RFC 6920]: https://www.rfc-editor.org/rfc/rfc6920.html#section-3
// [registry names]: https://www.iana.org/assignments/named-information/named-information.xhtml#hash-alg
package ni
