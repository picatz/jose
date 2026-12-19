package jwt

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
)

// Registered claim names.
//
// https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1
const (
	Issuer         = "iss" // https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.1
	Subject        = "sub" // https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.2
	Audience       = "aud" // https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.3
	ExpirationTime = "exp" // https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4
	NotBefore      = "nbf" // https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.5
	IssuedAt       = "iat" // https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.6
	ID             = "jti" // https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.7
)

// ClaimsSet is the JSON object of claims a JWT carries: claim names mapped to
// their values. Use [Get] for a required value or index it directly:
//
//	sub, _ := claims[jwt.Subject].(string)
//
// A ClaimsSet decoded by [Parse] or a [Verifier] holds the types
// encoding/json produces, except that "exp", "nbf" and "iat" are int64 and
// "aud" is a string or a []string. [ClaimsSet.Audiences] reads either form.
//
// https://www.rfc-editor.org/rfc/rfc7519.html#section-4
type ClaimsSet map[string]any

// ErrClaimNotFound reports an absent claim in [Get] or [ClaimsSet.Audiences].
// Test for it with [errors.Is]. A present JSON null wraps [ErrClaims].
var ErrClaimNotFound = errors.New("jwt: claim not found")

// Get returns the value of name as a T without converting it. It returns
// an error wrapping [ErrClaimNotFound] for a missing claim or [ErrClaims]
// for a JSON null or type mismatch. A zero value of T can be a valid claim.
//
// Get does not verify the token or enforce application policy. For the
// two JSON representations of "aud", use [ClaimsSet.Audiences].
func Get[T any](claims ClaimsSet, name string) (T, error) {
	var zero T
	value, present := claims[name]
	if !present {
		return zero, fmt.Errorf("%w: %q", ErrClaimNotFound, name)
	}
	if value == nil {
		return zero, fmt.Errorf("%w: %q is null", ErrClaims, name)
	}
	v, ok := value.(T)
	if !ok {
		return zero, fmt.Errorf("%w: %q has type %T, want %v", ErrClaims, name, value, reflect.TypeFor[T]())
	}
	return v, nil
}

// Audiences returns a fresh slice containing the "aud" claim, preserving
// order and duplicates. It accepts a single string or an array of strings.
// Errors wrap [ErrClaimNotFound] for a missing claim or [ErrClaims] for
// null or malformed values. An empty array yields an empty slice.
//
// Set [Verifier.Audience] to check membership during verification.
//
// https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.3
func (c ClaimsSet) Audiences() ([]string, error) {
	value, err := Get[any](c, Audience)
	if err != nil {
		return nil, err
	}
	switch aud := value.(type) {
	case string:
		return []string{aud}, nil
	case []string:
		if aud != nil {
			return slices.Clone(aud), nil
		}
	case []any:
		if aud == nil {
			break
		}
		list := make([]string, len(aud))
		for i, item := range aud {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%w: %q holds a non-string at index %d", ErrClaims, Audience, i)
			}
			list[i] = s
		}
		return list, nil
	}
	return nil, fmt.Errorf("%w: %q must be a string or array of strings", ErrClaims, Audience)
}
