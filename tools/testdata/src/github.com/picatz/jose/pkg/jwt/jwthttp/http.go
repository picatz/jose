package jwthttp

import "github.com/picatz/jose/pkg/jwt"

func VerifyAuthorization[T any](any, jwt.TypedVerifier[T], []string) (T, error) {
	var t T
	return t, nil
}
