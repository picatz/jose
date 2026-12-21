// Package jwt mints, decodes and verifies JSON Web Tokens as defined by
// [RFC 7519], following the [RFC 8725] best current practices.
//
// Only signed tokens (a JWS in compact serialization) are supported.
//
// # Minting
//
// [New] signs a claims set with a key and returns a [*Token]. The key is
// anything [jws.New] accepts, including any [crypto.Signer]. New copies the
// header parameters and claims it is given, adds "typ": "JWT", checks the
// types of the registered claims, and never produces an unsecured token
// (alg "none", [RFC 7519 §6]).
//
// Claim names are untyped string constants and a [ClaimsSet] is a plain
// map. Use [Get] to read a claim such as [Subject].
//
// # Decoding
//
// [Parse] decodes a compact JWT without verifying it. Nothing it returns is
// trustworthy: use it to look at a token (for example to read the "kid"),
// never to make an authorization decision. The structure it checks is that of
// [RFC 7519 §7.2].
//
// # Verifying
//
// When using replay or revocation caches, require a nonempty "jti" and
// scope it to the verified issuer. Avoid using the raw token string.
// ECDSA signatures are malleable, so the holder of a valid
// ES256, ES384 or ES512 token can derive another valid string for it.
//
// A [Verifier] checks the signature and the claims in one call, and is the
// only safe way to accept a token. Following [RFC 8725 §3], it takes the
// algorithm from an allowlist and never from the token alone, checks "typ",
// requires the issuer, audience and expiry to be checked unless the caller
// opts out by name, and bounds the token's size. A refused token gives an
// error wrapping [ErrInvalidToken] and one of [ErrFormat], [ErrSignature],
// [ErrExpired], [ErrNotYetValid] or [ErrClaims]. A failed key source gives
// [ErrKeysUnavailable], which is not a refusal and does not wrap
// [ErrInvalidToken], so a server can retry rather than answer 401.
//
// Set [Verifier.Algorithms] from trusted configuration. With one allowed
// algorithm, a fixed key needs no additional restriction. When accepting
// several algorithms, set [Key.Algorithm] on each key so a key valid for
// multiple schemes (such as RSA) is used only for its intended scheme.
// A key cannot enable an algorithm outside the verifier's allowlist.
// Keep symmetric secrets and asymmetric public keys in separate policies.
//
// For signed OAuth access tokens, set [Verifier.RequireAccessToken] and
// leave [Verifier.Types] nil. This checks the RFC 9068 profile including
// the syntax of "scope". Check the permissions for each resource separately.
//
// # Keys
//
// A Verifier gets its keys from a [KeySource]: [Keys] for a fixed list,
// [KeysFromSet] for a parsed JWK Set, or a refreshing source such as
// jwkhttp.Keys, which serves a remote JWKS URL.
//
// # Reading verified claims
//
// Choose one verification path for each token.
//
//   - For individual claims, call [Verifier.Verify] and read the resulting
//     map with [Get]. Use [errors.Is] with [ErrClaimNotFound] for an absent
//     claim and [ErrClaims] for a null or mistyped value.
//   - For a struct, use [VerifyAs] with explicit JSON tags. Check required
//     fields, since missing fields retain their zero values.
//   - For reusable application checks, use [TypedVerifier]. Its
//     [TypedVerifier.VerifyBearer] method also rejects sender-constrained
//     tokens carrying a "cnf" claim.
//
// [ClaimsSet.Audiences] and [AudienceList] handle both audience forms.
// Set [Verifier.Audience] to enforce membership. A verified "jti", if
// present, is a string. Numbers outside the float64 range cause [ErrClaims].
//
// # Confirmation
//
// [ConfirmationFor] builds a "cnf" claim that binds a token to a holder's
// key by its JWK Thumbprint ([RFC 7800 §3.1]), as used by DPoP; see
// [ClaimsSet.ConfirmedThumbprint] to read it back.
//
// # Actors
//
// [ClaimsSet.Actors], [ClaimsSet.SetActors] and [ClaimsSet.AllowedActor]
// read and write the delegation chain in the "act" and "may_act" claims
// ([RFC 8693 §4.1], [RFC 8693 §4.4]).
//
// # Scope
//
// For a signed JWT inside a JWE, decrypt the outer message first and
// check its protected "cty" ([RFC 7519 §5.2]). Pass only the inner JWT
// to [Verifier.Verify]. See the [nested JWT example].
//
// [nested JWT example]: https://pkg.go.dev/github.com/picatz/jose/pkg/jwe#example-Decrypter-NestedJWT
// [RFC 7519]: https://www.rfc-editor.org/rfc/rfc7519.html
// [RFC 7519 §5.2]: https://www.rfc-editor.org/rfc/rfc7519.html#section-5.2
// [RFC 7519 §6]: https://www.rfc-editor.org/rfc/rfc7519.html#section-6
// [RFC 7519 §7.2]: https://www.rfc-editor.org/rfc/rfc7519.html#section-7.2
// [RFC 8725]: https://www.rfc-editor.org/rfc/rfc8725.html
// [RFC 8725 §3]: https://www.rfc-editor.org/rfc/rfc8725.html#section-3
// [RFC 7800 §3.1]: https://www.rfc-editor.org/rfc/rfc7800.html#section-3.1
// [RFC 8693 §4.1]: https://www.rfc-editor.org/rfc/rfc8693.html#section-4.1
// [RFC 8693 §4.4]: https://www.rfc-editor.org/rfc/rfc8693.html#section-4.4
package jwt
