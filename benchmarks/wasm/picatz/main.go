package main

import (
	"context"

	"github.com/picatz/jose/benchmarks/wasm/internal/run"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

func main() { run.Main(verifier) }

func verifier(name string, key any) run.Verify {
	alg := jwa.Algorithm(name)
	v := jwt.Verifier{
		Issuer: run.Issuer, Audience: run.Audience, Leeway: run.Leeway,
		Algorithms: []jwa.Algorithm{alg},
		Keys:       jwt.Keys{{ID: "current", Algorithm: alg, Public: key}},
	}
	return func(raw string) bool { _, err := v.Verify(context.Background(), raw); return err == nil }
}
