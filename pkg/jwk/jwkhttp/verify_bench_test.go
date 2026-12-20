package jwkhttp_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json/v2"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwk/jwkhttp"
	"github.com/picatz/jose/pkg/jwt"
)

// BenchmarkVerifyCachedKeys shares a warmed issuer cache across concurrent
// requests carrying ES256 JWTs signed by different rotation keys.
func BenchmarkVerifyCachedKeys(b *testing.B) {
	const issuer = "https://issuer.example"
	var set jwk.Set
	var tokens [8]string
	for i := range tokens {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		v, err := jwk.PublicValue(key)
		if err != nil {
			b.Fatal(err)
		}
		id := strconv.Itoa(i)
		v[jwk.KeyID] = id
		set.Keys = append(set.Keys, v)
		token, err := jwt.New(header.Parameters{header.Algorithm: jwa.ES256, header.KeyID: id, header.Type: "JWT"}, jwt.ClaimsSet{
			jwt.Issuer:         issuer,
			jwt.Subject:        "user-" + id,
			jwt.Audience:       "orders",
			jwt.IssuedAt:       time.Now(),
			jwt.ExpirationTime: time.Now().Add(time.Hour),
			"scope":            "orders:read",
			"roles":            []string{"reader", "member"},
		}, key)
		if err != nil {
			b.Fatal(err)
		}
		tokens[i] = token.String()
	}
	data, err := json.Marshal(set)
	if err != nil {
		b.Fatal(err)
	}
	var hits atomic.Int32
	transport := fetchFunc(func(*http.Request) (*http.Response, error) {
		hits.Add(1)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})
	source := &jwkhttp.Keys{URL: issuer + "/jwks", Client: &http.Client{Transport: transport}}
	verifier := jwt.Verifier{
		Keys:       source,
		Algorithms: []jwa.Algorithm{jwa.ES256},
		Types:      []string{"JWT"},
		Issuer:     issuer,
		Audience:   "orders",
	}
	ctx := b.Context()
	if _, err := verifier.Verify(ctx, tokens[0]); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			if _, err := verifier.Verify(ctx, tokens[i%len(tokens)]); err != nil {
				b.Error(err)
				return
			}
			i++
		}
	})
	if hits.Load() != 1 {
		b.Fatalf("got %d fetches, want 1", hits.Load())
	}
}
