// Package jwe implements JSON Web Encryption (JWE) as defined in RFC 7516,
// in the compact serialization and the JSON Serialization (general and
// flattened, with multiple recipients: see [ParseJSON], [EncryptJSON] and
// [Decrypter.DecryptJSON]), with the key management and content encryption
// algorithms of RFC 7518 and the X25519 key agreement of RFC 8037.
//
// # Algorithms
//
// Key management ("alg"):
//
//   - "dir": a shared key used directly as the content key (RFC 7518 §4.5)
//   - "A128KW", "A192KW", "A256KW": AES Key Wrap under a shared key (§4.4)
//   - "ECDH-ES" and "ECDH-ES+A128KW/A192KW/A256KW": ephemeral-static ECDH on
//     P-256, P-384, P-521 or X25519 with the Concat KDF (§4.6, RFC 8037 §3.2)
//   - "RSA-OAEP", "RSA-OAEP-256": RSAES-OAEP with keys of at least 2048 bits
//     (§4.3)
//
// Content encryption ("enc"): "A128GCM", "A192GCM", "A256GCM" (§5.3) and
// "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512" (§5.2).
//
// RSA1_5, PBES2 and compression ("zip") are deliberately not implemented:
// RSA1_5 invites padding-oracle attacks (RFC 8725 §3.2), PBES2 turns a
// guessable password into a key, and compressing before encryption can leak
// plaintext (RFC 8725 §3.6). The AES GCM key wrapping algorithms "A128GCMKW",
// "A192GCMKW" and "A256GCMKW" (RFC 7518 §4.7, optional to implement) are not
// implemented either. Objects that use any of them are rejected with
// [ErrUnsupported].
//
// # Decrypting
//
// A [Decrypter] bundles the recipient's key with the policy (allowed
// algorithms and understood "crit" extensions) for [Decrypter.Decrypt]
// (compact) and [Decrypter.DecryptJSON] (JSON Serialization). Key and
// authentication failures return [ErrDecryption]. Malformed messages and
// disallowed algorithms can return distinct errors.
// Limit input bytes before parsing. [ParseJSON] and [Decrypter.DecryptJSON]
// accept at most 16 recipients because each may require a private key
// operation. Both return [ErrMalformed] above that limit.
//
// When a JSON message belongs to a particular resource, supply its public
// identifier to [Decrypter.DecryptJSONWithAAD]. Derive the expected value
// independently of the message. Unprotected headers are routing hints.
//
// # Keys
//
// Encryption takes the recipient's public key (*[ecdh.PublicKey],
// *[ecdsa.PublicKey] or *[rsa.PublicKey]) or a shared []byte key. Decryption
// takes a [KeyAgreement] for ECDH-ES (which *[ecdh.PrivateKey] implements,
// and hardware keys can implement without exporting the scalar), an
// *[ecdsa.PrivateKey], a [crypto.Decrypter] with an RSA public key, or the
// shared []byte key.
//
// # Trust
//
// A successful decryption proves the content was encrypted to the
// recipient's key and not modified. It does not identify the sender:
// anyone holding the recipient's public key can produce a valid JWE. Sign
// first when the sender matters.
//
// For a signed JWT inside a JWE, require "cty" to be "JWT" in the protected
// header and verify the plaintext with [jwt.Verifier] before using any
// claims. See the nested JWT example on [Decrypter].
//
// [jwt.Verifier]: https://pkg.go.dev/github.com/picatz/jose/pkg/jwt#Verifier
package jwe
