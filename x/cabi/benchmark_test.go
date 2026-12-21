package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"testing"

	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

// BenchmarkGo measures Go verification without the C transition or token copy.
// Run make vectors first so both programs consume the same signed input.
func BenchmarkGo(b *testing.B) {
	key, err := os.ReadFile("build/key")
	if err != nil {
		b.Fatal(err)
	}
	data, err := os.ReadFile("build/tokens")
	if err != nil {
		b.Fatal(err)
	}
	raw, _, _ := bytes.Cut(data, []byte("\n"))
	token := string(raw)
	v := verifier{Verifier: &jwt.Verifier{
		Issuer: "https://issuer.example", Audience: "orders", Types: []string{"JWT"},
		Algorithms: []jwa.Algorithm{jwa.Ed25519},
		Keys:       jwt.Keys{{Algorithm: jwa.Ed25519, Public: ed25519.PublicKey(key)}},
	}}
	ctx := context.Background()
	verify := func() bool {
		c, err := v.VerifyBearer(ctx, token)
		return err == nil && c.Subject == "Zoë"
	}
	b.Run("serial", func(b *testing.B) {
		for b.Loop() {
			if !verify() {
				b.Fatal("verification failed")
			}
		}
	})
	b.Run("parallel", func(b *testing.B) {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if !verify() {
					b.Error("verification failed")
					return
				}
			}
		})
	})
}
