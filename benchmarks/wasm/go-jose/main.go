package main

import (
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/picatz/jose/benchmarks/wasm/internal/run"
)

func main() { run.Main(verifier) }

func verifier(name string, key any) run.Verify {
	expected := jwt.Expected{Issuer: run.Issuer, AnyAudience: jwt.Audience{run.Audience}}
	algs := []jose.SignatureAlgorithm{jose.SignatureAlgorithm(name)}
	return func(raw string) bool {
		t, err := jwt.ParseSigned(raw, algs)
		if err != nil {
			return false
		}
		var c jwt.Claims
		return t.Claims(key, &c) == nil && c.Expiry != nil && c.ValidateWithLeeway(expected, run.Leeway) == nil
	}
}
