package jwthttp

import (
	"context"
	"errors"
	"net/http"

	"github.com/picatz/jose/pkg/jwt"
)

// RequireBearer calls next with verified claims from a single Authorization
// header. Serve over TLS. Configure the verifier for the expected access
// token type, issuer and audience. Tokens with a "cnf" claim are rejected.
//
// Missing or invalid credentials receive 401, duplicate headers 400,
// unavailable keys or checks 503 and configuration errors 500. Responses omit
// verification details. Handle resource authorization in next (for
// example, return 403 for insufficient permissions). For custom error
// handling use [BearerToken] and [jwt.TypedVerifier.VerifyBearer] directly.
func RequireBearer[T any](v jwt.TypedVerifier[T], next func(http.ResponseWriter, *http.Request, T)) http.Handler {
	if next == nil {
		panic("jwthttp: nil handler")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := BearerToken(r)
		if err != nil {
			if len(r.Header.Values("Authorization")) > 1 {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_request"`)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		claims, err := v.VerifyBearer(r.Context(), raw)
		switch {
		case err == nil:
			next(w, r, claims)
		case errors.Is(err, jwt.ErrCheckUnavailable), errors.Is(err, jwt.ErrKeysUnavailable):
			w.WriteHeader(http.StatusServiceUnavailable)
		case errors.Is(err, jwt.ErrInvalidToken):
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
}
