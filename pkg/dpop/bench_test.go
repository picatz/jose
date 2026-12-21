package dpop_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"sync/atomic"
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

// BenchmarkVerifyReplay measures a shared resource server verifier. Sign
// distinct proofs outside the timed region so each request enters the cache.
func BenchmarkVerifyReplay(b *testing.B) {
	signer := newSigner(b, newP256(b))
	req := dpop.Request{
		Method:      http.MethodGet,
		URI:         "https://api.example.com/v1/accounts/123/orders?limit=20",
		AccessToken: "opaque-access-token",
		Nonce:       "server-nonce",
		Thumbprint:  signer.Thumbprint(),
	}
	opts := dpop.ProofOptions{AccessToken: req.AccessToken, Nonce: req.Nonce}
	proofs := make([]string, b.N)
	for i := range proofs {
		proof, err := signer.Proof(req.Method, req.URI, opts)
		if err != nil {
			b.Fatal(err)
		}
		proofs[i] = proof
	}
	verifier := dpop.Verifier{Now: clock, Replay: dpop.NewMemoryReplayCache(b.N, clock)}
	var index atomic.Uint64
	ctx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := verifier.Verify(ctx, proofs[index.Add(1)-1], req); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

// BenchmarkSignProof reuses the client key across resource requests.
func BenchmarkSignProof(b *testing.B) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	for _, signer := range []*dpop.Signer{newSigner(b, newP256(b)), newSigner(b, ed)} {
		b.Run(string(signer.Algorithm()), func(b *testing.B) {
			opts := dpop.ProofOptions{AccessToken: "opaque-access-token", Nonce: "server-nonce"}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := signer.Proof(http.MethodGet, "https://api.example.com/orders?limit=20", opts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkSignProofParallel models concurrent requests from a shared client.
func BenchmarkSignProofParallel(b *testing.B) {
	signer := newSigner(b, newP256(b))
	opts := dpop.ProofOptions{AccessToken: "opaque-access-token", Nonce: "server-nonce"}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := signer.Proof(http.MethodGet, "https://api.example.com/orders?limit=20", opts); err != nil {
				b.Error(err)
				return
			}
		}
	})
}
