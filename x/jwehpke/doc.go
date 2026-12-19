//go:build go1.26

// Package jwehpke implements experimental single-recipient JWE with
// [crypto/hpke] in Base mode, following [draft-ietf-jose-hpke-encrypt-22].
// Its API and wire format may change with the draft.
//
// Choose a [Suite] from trusted configuration and dedicate each recipient
// key to one algorithm. Never select a suite from unverified input. Anyone
// with the public key can encrypt a message. Authenticate the sender
// separately when necessary, for example by verifying an inner JWS.
//
// Supported algorithms are HPKE-0 (P-256), HPKE-1 (P-384), HPKE-2
// (P-521), HPKE-3 and HPKE-4 (X25519), and HPKE-7 (P-256). All except
// HPKE-4 also support the corresponding -KE algorithm.
//
// Compact and flattened JSON serializations support Integrated Encryption
// and Key Encryption with AES-GCM content encryption. Only protected alg, kid,
// enc and ek are accepted. X448, PSKs, compression, extensions and multi-recipient
// serialization are unsupported. Bound the size of messages before decoding.
//
// [draft-ietf-jose-hpke-encrypt-22]: https://www.ietf.org/archive/id/draft-ietf-jose-hpke-encrypt-22.html
package jwehpke
