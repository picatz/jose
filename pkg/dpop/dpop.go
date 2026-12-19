package dpop

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"

	"github.com/picatz/jose/internal/base64url"
	"github.com/picatz/jose/pkg/jwt"
)

// Media type, header and error names.
const (
	// Type is the "typ" header value of every proof.
	// https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2
	Type = "dpop+jwt"

	// HeaderName carries the proof on a request.
	// https://www.rfc-editor.org/rfc/rfc9449.html#section-4.1
	HeaderName = "DPoP"

	// NonceHeaderName carries a server-supplied nonce on a response.
	// https://www.rfc-editor.org/rfc/rfc9449.html#section-8
	NonceHeaderName = "DPoP-Nonce"

	// AuthorizationScheme is the HTTP authentication scheme for
	// DPoP-bound access tokens.
	// https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1
	AuthorizationScheme = "DPoP"

	// TokenType is the "token_type" an authorization server returns for a
	// DPoP-bound access token.
	// https://www.rfc-editor.org/rfc/rfc9449.html#section-5
	TokenType = "DPoP"

	// ErrorInvalidProof is the OAuth error code for a rejected proof.
	// https://www.rfc-editor.org/rfc/rfc9449.html#section-5
	ErrorInvalidProof = "invalid_dpop_proof"

	// ErrorUseNonce is the OAuth error code asking the client to retry with
	// the nonce in the DPoP-Nonce response header.
	// https://www.rfc-editor.org/rfc/rfc9449.html#section-8
	ErrorUseNonce = "use_dpop_nonce"
)

// Claim names used in proofs and in DPoP-bound access tokens.
const (
	// https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2
	//
	// "jti", "iat" and "cnf" are [jwt.ID], [jwt.IssuedAt] and
	// [jwt.Confirmation].
	ClaimHTTPMethod      = "htm"
	ClaimHTTPURI         = "htu"
	ClaimAccessTokenHash = "ath"
	ClaimNonce           = "nonce"
)

var (
	// ErrInvalidProof wraps every reason a proof is rejected. Servers
	// respond with [ErrorInvalidProof].
	ErrInvalidProof = errors.New("dpop: invalid proof")

	// ErrUseNonce means the proof lacked the nonce the server requires, or
	// carried a stale one. Servers respond with [ErrorUseNonce] and a fresh
	// DPoP-Nonce header. It also matches [ErrInvalidProof].
	ErrUseNonce = fmt.Errorf("%w: missing or stale nonce", ErrInvalidProof)

	// ErrReplay means the proof's "jti" was already used. It also matches
	// [ErrInvalidProof].
	ErrReplay = fmt.Errorf("%w: replayed", ErrInvalidProof)

	// ErrBinding means the proof key does not match the key the access
	// token or authorization code is bound to. It also matches
	// [ErrInvalidProof].
	ErrBinding = fmt.Errorf("%w: key does not match the token binding", ErrInvalidProof)
)

// AccessTokenHash returns the "ath" value for an access token: the
// base64url SHA-256 hash of its ASCII encoding.
//
// https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	s := base64url.Encode(sum[:])
	return s
}

// BoundThumbprint returns the "jkt" member of the "cnf" claim in a JWT
// access token's claims. Pass the result as [Request.Thumbprint] when
// verifying the proof that accompanies the token. To bind a token, set
// claims[jwt.Confirmation] to [jwt.ConfirmationFor] of the proof key.
//
// It is stricter than RFC 9449 §6.1: "cnf" must hold "jkt" and nothing
// else, because a token also bound another way (such as RFC 8705
// "x5t#S256") would have that binding silently ignored here.
//
// https://www.rfc-editor.org/rfc/rfc9449.html#section-6.1
func BoundThumbprint(claims map[string]any) (string, error) {
	cnf, ok := claims[jwt.Confirmation]
	if !ok {
		return "", fmt.Errorf("%w: access token has no %q claim", ErrBinding, jwt.Confirmation)
	}
	jkt, ok := jwt.ClaimsSet{jwt.Confirmation: cnf}.ConfirmedThumbprint()
	if !ok {
		return "", fmt.Errorf("%w: %q must be an object whose only member is a string %q", ErrBinding, jwt.Confirmation, "jkt")
	}
	return jkt, nil
}

func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	return maps.Clone(m)
}
