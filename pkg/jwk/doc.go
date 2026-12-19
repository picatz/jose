// Package jwk implements JSON Web Keys and JWK Sets (RFC 7517) with the key
// representations of RFC 7518 §6, RFC 8037 and [RFC 9964].
//
// A [Key] is the JSON object itself, a map indexed by member name. [PublicKey]
// and [PrivateKey] turn one into a standard library key (and check that it is
// valid: points on the curve, bounded RSA sizes), and [PublicValue] turns a
// key back into a minimal public JWK. [ParseSet] reads a JWK Set strictly.
//
// # Algorithm Key Pairs
//
// An ML-DSA key uses [KeyTypeAKP]. Its [Algorithm] and [Pub] members
// identify the parameter set and public key. The [Priv] member contains
// the secret seed. Publish only the result of [PublicValue].
//
// # Related packages
//
// [github.com/picatz/jose/pkg/jwk/jwkhttp] fetches sets over HTTP.
// [github.com/picatz/jose/pkg/jwk/thumbprint] computes key identifiers.
//
// [RFC 9964]: https://www.rfc-editor.org/rfc/rfc9964.html#section-3
package jwk
