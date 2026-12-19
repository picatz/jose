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
// [draft-ietf-jose-hpke-pq-pqt-02] adds HPKE-8 (ML-KEM-768 with P-256),
// HPKE-9 (ML-KEM-768 with X25519), HPKE-10 (ML-KEM-1024 with P-384),
// HPKE-12 (ML-KEM-768) and HPKE-13 (ML-KEM-1024), including their -KE
// forms. Use [crypto/hpke.KEM.NewPublicKey] with the serialized public key
// from a trusted source after checking its algorithm binding.
//
// Compact and flattened JSON serializations support Integrated Encryption
// and Key Encryption with AES-GCM content encryption. Only protected alg, kid,
// enc and ek are accepted. X448, PSKs, compression, extensions and multi-recipient
// serialization are unsupported. Bound the size of messages before decoding.
//
// [draft-ietf-jose-hpke-pq-pqt-02]: https://www.ietf.org/archive/id/draft-ietf-jose-hpke-pq-pqt-02.html
// [draft-ietf-jose-hpke-encrypt-22]: https://www.ietf.org/archive/id/draft-ietf-jose-hpke-encrypt-22.html
package jwehpke
