package jwt

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/picatz/jose/internal/base64url"
	"github.com/picatz/jose/internal/compact"
	"github.com/picatz/jose/internal/strictjson"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
)

// ErrInvalidToken reports a token that cannot be decoded, or that a
// [Verifier] refuses; the Verifier's more specific errors wrap it.
var ErrInvalidToken = errors.New("jwt: invalid token")

// Type "JWT" is the media type used by JSON Web Token (JWT).
//
// # Example
//
//	header := header.Parameters{
//		header.Type:      jwt.Type,
//		header.Algorithm: jwa.HS256,
//	}
//
// https://www.rfc-editor.org/rfc/rfc7515.html#section-3.3
const Type = "JWT"

// Token is a decoded JSON Web Token, a string representing a
// set of claims as a JSON object that is encoded in a JWS or
// JWE, enabling the claims to be digitally signed or MACed
// and/or encrypted.
//
// At this time, only JWS JWTs are supported. In other words,
// these tokens are only signed, not encrypted.
//
// JWTs contain three parts, separated by dots (".") which are:
//
//  1. Header
//  2. Claims (Payload)
//  3. Signature
//
// https://datatracker.ietf.org/doc/html/rfc7519#section-1
type Token struct {
	// Header is the set of parameters that are used to describe
	// the cryptographic operations applied to the JWT claims set.
	Header header.Parameters

	// Claims is the set of claims that are asserted by the JWT.
	//
	// This is sometimes referred to as the "payload".
	Claims ClaimsSet

	// Signature is the cryptographic signature or MAC value
	// that is used to validate the JWT.
	Signature []byte

	// raw is the (original) string representation of the JWT.
	raw string
}

// New signs claims under params with key and returns the token.
//
// params must name the signing algorithm; New adds "typ": "JWT" when it is
// absent and refuses any other "typ". It refuses alg "none": an unsecured JWT
// (RFC 7519 §6) is never minted. claims must not be empty. Registered claims
// are checked for their RFC 7519 §4.1 types: "exp", "nbf" and "iat" are
// int64 or time.Time (stored as Unix seconds), "iss" and "sub" and "jti" are
// strings (or [fmt.Stringer]s), and "aud" is a string or []string. An empty
// "iss" is refused.
//
// key is whatever [jws.New] accepts: a []byte or string secret for HS*, an
// *rsa.PrivateKey, *ecdsa.PrivateKey or ed25519.PrivateKey, or any
// [crypto.Signer], such as a hardware-backed or KMS key. The "alg" header must
// suit the key; [jwa.ForKey] picks the conventional algorithm for a key.
//
// New does not modify params or claims: the token holds copies. The copies
// are shallow, so nested maps and slices are shared with the caller; the
// signed serialization ([Token.String]) does not change if they are.
func New(params header.Parameters, claims ClaimsSet, key any) (*Token, error) {
	// Given params set cannot be empty.
	if len(params) == 0 {
		return nil, fmt.Errorf("jwt: cannot create token with empty header parameters")
	}
	if key == nil {
		return nil, fmt.Errorf("jwt: cannot create token with a nil key")
	}

	// An unsecured JWT (RFC 7519 §6) is never minted: anyone could forge one.
	if alg, _ := params.Algorithm(); alg == jwa.None {
		return nil, fmt.Errorf("jwt: cannot create an unsecured token with alg %q", jwa.None)
	}

	// Given claims set cannot be empty.
	// RFC 7797 §7 forbids unencoded payloads in JWTs.
	if params[header.Base64URLEncodePayload] == false {
		return nil, fmt.Errorf("jwt: %w: unencoded payloads are not allowed", ErrFormat)
	}
	if len(claims) == 0 {
		return nil, fmt.Errorf("jwt: cannot create token with empty claims set")
	}

	params = maps.Clone(params)
	claims = maps.Clone(claims)

	// Verify or otherwise handle registered claim types nicely.
	for name, value := range claims {
		switch name {
		case ExpirationTime, NotBefore, IssuedAt:
			switch v := value.(type) {
			case int64:
			case time.Time:
				claims[name] = v.Unix()
			default:
				return nil, fmt.Errorf("jwt: cannot use type %T with %q claim", v, name)
			}
		case Issuer, Subject, ID:
			switch v := value.(type) {
			case string:
				if name == Issuer && v == "" {
					return nil, fmt.Errorf("jwt: issuer claim cannot be empty string")
				}
			case fmt.Stringer:
				s := v.String()
				if name == Issuer && s == "" {
					return nil, fmt.Errorf("jwt: issuer claim cannot be empty string")
				}
				claims[name] = s
			default:
				return nil, fmt.Errorf("jwt: cannot use type %T with %q claim", v, name)
			}
		case Audience:
			if list, ok := value.(AudienceList); ok {
				if list == nil {
					return nil, fmt.Errorf("jwt: %w: nil audience list", ErrClaims)
				}
				value = []string(list)
				claims[name] = value
			}
			switch v := value.(type) {
			case string:
				// Empty-audience checking is left to the verifier.
			case fmt.Stringer:
				claims[name] = v.String()
			case []string:
				for i, aud := range v {
					if aud == "" {
						return nil, fmt.Errorf("jwt: audience claim array element %d cannot be empty string", i)
					}
				}
			default:
				return nil, fmt.Errorf("jwt: cannot use type %T with %q claim", v, name)
			}
		}
	}

	// Ensure the "typ" header parameter is "JWT".
	if !params.Has(header.Type) {
		params[header.Type] = Type
	} else if existing, err := params.Get(header.Type); err == nil && existing != Type {
		return nil, fmt.Errorf("jwt: header type %v is not supported", existing)
	}

	token := &Token{Header: params, Claims: claims}
	if err := token.sign(key); err != nil {
		return nil, fmt.Errorf("jwt: failed to sign token: %w", err)
	}
	return token, nil
}

// String returns the compact serialization of the token:
// base64url(header).base64url(claims).base64url(signature).
//
// It is the serialization computed when the token was signed by [New] or
// decoded by [Parse] or a [Verifier]; later changes to Header, Claims or
// Signature are not reflected. A token that was never signed or decoded,
// such as the zero Token or one built by hand, returns "".
func (t *Token) String() string {
	if t == nil {
		return ""
	}
	return t.raw
}

// sign signs the token's current Header and Claims with key through the
// shared JWS implementation, and caches the compact serialization.
func (t *Token) sign(key any) error {
	typ, err := t.Header.Type()
	if err != nil {
		return fmt.Errorf("invalid JWT header type: %w", err)
	}
	if typ != Type {
		return fmt.Errorf("invalid JWT header type: %q", typ)
	}
	claimsBytes, err := strictjson.MarshalObject(t.Claims)
	if err != nil {
		return fmt.Errorf("failed to marshal claims: %w", err)
	}
	signed := jws.Signature{Header: t.Header, Payload: claimsBytes}
	if _, err := signed.Sign(key); err != nil {
		return err
	}
	t.Signature = signed.Signature
	t.raw = signed.String()
	return nil
}

// Parse decodes a compact JWT without verifying it. The header and
// claims set must each be a JSON object (RFC 7519 §7.2).
//
// # Warning
//
// Parse checks the token's structure only: it verifies neither the signature
// nor any claim, so nothing in the returned token is trustworthy, and it
// accepts alg "none". Use a [Verifier] to verify a token. Errors wrap
// [ErrInvalidToken] and [ErrFormat].
func Parse(input string) (*Token, error) {
	var parts [3]string
	if input == "" {
		return nil, malformed("token is empty")
	}
	if !compact.Split(input, parts[:]) {
		return nil, malformed("expected 2 dots, got %d", strings.Count(input, "."))
	}

	h, err := decodeObject[header.Parameters](parts[0], "JOSE header")
	if err != nil {
		return nil, err
	}

	// "alg" must be a JSON string; it is never coerced.
	if v, ok := h[header.Algorithm]; ok {
		alg, isString := v.(string)
		if !isString {
			return nil, malformed("%q header is %T, not a string", header.Algorithm, v)
		}
		h[header.Algorithm] = jwa.Algorithm(alg)
	}

	claims, err := decodeObject[ClaimsSet](parts[1], "claims")
	if err != nil {
		return nil, err
	}
	if err := claims.normalize(); err != nil {
		return nil, err
	}

	signature, err := base64url.Decode(parts[2])
	if err != nil {
		return nil, malformed("failed to decode signature base64: %w", err)
	}
	return &Token{Header: h, Claims: claims, Signature: signature, raw: input}, nil
}

// Both JWT segments must decode to JSON objects. JSON null would otherwise
// unmarshal into a nil map without reporting an error.
func decodeObject[T ~map[string]any](segment, name string) (T, error) {
	data, err := base64url.Decode(segment)
	if err != nil {
		return nil, malformed("failed to decode %s base64: %w", name, err)
	}
	obj, err := strictjson.Object(data)
	if err != nil {
		return nil, malformed("failed to decode %s JSON: %w", name, err)
	}
	return obj, nil
}

type contextKey struct{}

// NewContext returns a copy of ctx that carries token.
func NewContext(ctx context.Context, token *Token) context.Context {
	return context.WithValue(ctx, contextKey{}, token)
}

// FromContext returns the Token in ctx, or nil if there is none.
func FromContext(ctx context.Context) *Token {
	token, _ := ctx.Value(contextKey{}).(*Token)
	return token
}

// malformed reports a token that is not a well-formed JWT.
func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %w: "+format, append([]any{ErrInvalidToken, ErrFormat}, args...)...)
}
