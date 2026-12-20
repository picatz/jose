package jwkhttp_test

import (
	"net/http"
	"testing"

	"github.com/picatz/jose/pkg/jwk/jwkhttp"
)

// Measure steady-state key selection after the first fetch.
func BenchmarkCachedKeys(b *testing.B) {
	transport := fetchFunc(func(*http.Request) (*http.Response, error) {
		return keyResponse(), nil
	})
	source := &jwkhttp.Keys{
		URL:    "https://issuer.example/.well-known/jwks.json",
		Client: &http.Client{Transport: transport},
	}
	ctx := b.Context()
	if _, err := source.Keys(ctx, "one"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		keys, err := source.Keys(ctx, "one")
		if err != nil || len(keys) != 1 || keys[0].ID != "one" {
			b.Fatalf("lookup: %v, %v", keys, err)
		}
	}
}
