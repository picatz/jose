package jwt

import (
	"context"
	"errors"
	"fmt"
)

// ErrCheckUnavailable means an application claim check could not reach
// a decision. Wrap it in a [ClaimCheck] when a required service is down.
// Reject the request without prompting the client to refresh its token.
var ErrCheckUnavailable = errors.New("jwt: claim check unavailable")

// ClaimCheck checks an application requirement on verified claims.
// Treat claims as read-only. Return an error for a token that does not
// meet the requirement. Keep resource authorization in the application.
type ClaimCheck[T any] func(context.Context, T) error

// TypedVerifier combines a [Verifier] with application-specific checks.
// Configure it before use. Concurrent calls require concurrency-safe checks.
type TypedVerifier[T any] struct {
	Verifier *Verifier
	// Checks run in order after verification and decoding, stopping at
	// the first error. An empty slice adds no checks. A nil entry is invalid.
	Checks []ClaimCheck[T]
}

// Verify calls [VerifyAs] and applies the configured checks. On any error
// it returns the zero value of T. A rejected check wraps [ErrInvalidToken],
// [ErrClaims] and the check's error. Context cancellation takes precedence
// over a check's result. Errors matching [ErrCheckUnavailable] pass
// through unchanged, without adding [ErrInvalidToken] or [ErrClaims].
func (v TypedVerifier[T]) Verify(ctx context.Context, raw string) (T, error) {
	return v.verify(ctx, raw, false)
}

// VerifyBearer is like [TypedVerifier.Verify] but rejects any token
// containing a "cnf" claim before application decoding or checks.
// Sender-constrained tokens require a separate proof of possession.
func (v TypedVerifier[T]) VerifyBearer(ctx context.Context, raw string) (T, error) {
	return v.verify(ctx, raw, true)
}

func (v TypedVerifier[T]) verify(ctx context.Context, raw string, bearer bool) (T, error) {
	var zero T
	for i, check := range v.Checks {
		if check == nil {
			return zero, fmt.Errorf("jwt: nil claim check at index %d", i)
		}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	claims, err := verifyAs[T](ctx, v.Verifier, raw, bearer)
	if err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	for _, check := range v.Checks {
		err := check(ctx, claims)
		if canceled := ctx.Err(); canceled != nil {
			return zero, canceled
		}
		if errors.Is(err, ErrCheckUnavailable) {
			return zero, err
		}
		if err != nil {
			return zero, fmt.Errorf("%w: %w: %w", ErrInvalidToken, ErrClaims, err)
		}
	}
	return claims, nil
}
