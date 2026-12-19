package jwthttp

import (
	"errors"
	"net/http"

	"github.com/picatz/jose/internal/httpauth"
	"github.com/picatz/jose/pkg/jwt"
)

// ErrNoBearerToken means a request carries no bearer token in its
// Authorization header.
var ErrNoBearerToken = errors.New("jwthttp: no bearer token in the Authorization header")

// BearerToken returns the token from a request's single "Authorization: Bearer"
// header. The scheme name is matched without regard to case.
//
// The token is untrusted: parse and verify it before using it.
func BearerToken(r *http.Request) (string, error) {
	token, ok := httpauth.Credential(r.Header.Values("Authorization"), "Bearer")
	if !ok {
		return "", ErrNoBearerToken
	}
	return token, nil
}

// Token is what [SetBearerToken] accepts: a compact token or a [jwt.Token].
type Token interface {
	string | *jwt.Token
}

// SetBearerToken sets a request's Authorization header to carry token as
// a bearer token.
func SetBearerToken[T Token](r *http.Request, token T) {
	var value string
	switch t := any(token).(type) {
	case string:
		value = t
	case *jwt.Token:
		value = t.String()
	}
	r.Header.Set("Authorization", "Bearer "+value)
}
