package dpop_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/dpop"
)

// Isolate verification of an ES256 token request. Reusing the same proof
// intentionally excludes the application's replay store.
func BenchmarkVerifyProof(b *testing.B) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	signer, err := dpop.NewSigner(key)
	if err != nil {
		b.Fatal(err)
	}
	req := dpop.Request{Method: http.MethodPost, URI: "https://as.example.com/token"}
	proof, err := signer.Proof(req.Method, req.URI, dpop.ProofOptions{})
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	verifier := dpop.Verifier{Now: func() time.Time { return now }}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verifier.Verify(b.Context(), proof, req); err != nil {
			b.Fatal(err)
		}
	}
}
