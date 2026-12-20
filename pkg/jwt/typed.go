package jwt

import (
	"context"
	"encoding/json/v2"
	"fmt"
)

// VerifyAs applies all of [Verifier.Verify]'s checks before decoding the
// signed JSON into a fresh T. Custom JSON methods run only after verification.
// Decoding uses [encoding/json/v2] defaults, including case-sensitive field
// names. Use explicit JSON tags. Unmatched claims are ignored for structs.
//
// Numeric dates retain their wire representation, including fractions.
// Use [AudienceList] for "aud". Missing fields keep their zero values and
// JSON null resets a field to zero. Check application requirements separately,
// using pointer fields when zero and absence have different meanings.
//
// On failure VerifyAs returns the zero value of T. A decoding error wraps
// [ErrInvalidToken], [ErrClaims] and the underlying JSON error.
func VerifyAs[T any](ctx context.Context, v *Verifier, raw string) (T, error) {
	return verifyAs[T](ctx, v, raw, false)
}

func verifyAs[T any](ctx context.Context, v *Verifier, raw string, bearer bool) (T, error) {
	var zero T
	signature, verified, err := v.verify(ctx, raw)
	if err != nil {
		return zero, err
	}
	if _, bound := verified[Confirmation]; bearer && bound {
		return zero, refuse(ErrClaims, "bearer token contains a confirmation claim")
	}
	// Decode the original bytes so integers need never round-trip through float64.
	var claims T
	if err := json.Unmarshal(signature.Payload, &claims); err != nil {
		return zero, fmt.Errorf("%w: %w: %w", ErrInvalidToken, ErrClaims, err)
	}
	return claims, nil
}

// AudienceList is a typed "aud" field. It decodes either a single JSON
// string or an array of strings. It encodes as a slice. Use [Verifier.Audience]
// to enforce membership.
type AudienceList []string

// UnmarshalJSON replaces a only on success.
func (a *AudienceList) UnmarshalJSON(data []byte) error {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	list, err := (ClaimsSet{Audience: value}).Audiences()
	if err != nil {
		return err
	}
	*a = list
	return nil
}
