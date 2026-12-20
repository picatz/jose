package main

import (
	"github.com/golang-jwt/jwt/v5"
	"github.com/picatz/jose/benchmarks/wasm/internal/run"
)

func main() { run.Main(verifier) }

func verifier(name string, key any) run.Verify {
	if jwt.GetSigningMethod(name) == nil {
		return nil
	}
	p := jwt.NewParser(jwt.WithValidMethods([]string{name}),
		jwt.WithIssuer(run.Issuer), jwt.WithAudience(run.Audience),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(run.Leeway),
	)
	keyFunc := func(*jwt.Token) (any, error) { return key, nil }
	return func(raw string) bool {
		_, err := p.ParseWithClaims(raw, new(jwt.RegisteredClaims), keyFunc)
		return err == nil
	}
}
