package main

import (
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/picatz/jose/benchmarks/wasm/internal/run"
)

func main() { run.Main(verifier) }

func verifier(name string, key any) run.Verify {
	alg, ok := jwa.LookupSignatureAlgorithm(name)
	if !ok {
		return nil
	}
	opts := []jwt.ParseOption{jwt.WithKey(alg, key), jwt.WithValidate(true),
		jwt.WithIssuer(run.Issuer), jwt.WithAudience(run.Audience),
		jwt.WithRequiredClaim("exp"), jwt.WithAcceptableSkew(run.Leeway),
	}
	return func(raw string) bool { _, err := jwt.ParseString(raw, opts...); return err == nil }
}
