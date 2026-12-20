package benchmarks_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/httprc/v3"
	xjwk "github.com/lestrrat-go/jwx/v3/jwk"
	jwx "github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwk/jwkhttp"
	"github.com/picatz/jose/pkg/jwt"
)

// BenchmarkCachedJWKS verifies rotating ES256 tokens against a warm HTTP cache.
// Each implementation sees the same eight keys and compact tokens.
func BenchmarkCachedJWKS(b *testing.B) {
	var set jwk.Set
	var tokens [8]string
	for i := range tokens {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		pub, err := jwk.PublicValue(key)
		if err != nil {
			b.Fatal(err)
		}
		id := strconv.Itoa(i)
		pub[jwk.KeyID], pub[jwk.Algorithm] = id, jwa.ES256
		set.Keys = append(set.Keys, pub)
		token, err := jwt.New(header.Parameters{header.Algorithm: jwa.ES256, header.KeyID: id}, jwt.ClaimsSet{
			jwt.Subject: subject, jwt.Issuer: issuer, jwt.Audience: audience, jwt.ExpirationTime: time.Now().Add(time.Hour),
		}, key)
		if err != nil {
			b.Fatal(err)
		}
		tokens[i] = token.String()
	}
	var requests atomic.Int32
	data, err := json.Marshal(set)
	if err != nil {
		b.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=3600")
		w.Write(data)
	}))
	defer server.Close()
	ctx := b.Context()
	v := jwt.Verifier{Keys: &jwkhttp.Keys{URL: server.URL}, Algorithms: []jwa.Algorithm{jwa.ES256}, Issuer: issuer, Audience: audience}
	cache, err := xjwk.NewCache(ctx, httprc.NewClient())
	if err != nil {
		b.Fatal(err)
	}
	defer cache.Shutdown(ctx)
	if err := cache.Register(ctx, server.URL); err != nil {
		b.Fatal(err)
	}
	keys, err := cache.CachedSet(server.URL)
	if err != nil {
		b.Fatal(err)
	}
	opts := []jwx.ParseOption{jwx.WithKeySet(keys), jwx.WithValidate(true), jwx.WithIssuer(issuer), jwx.WithAudience(audience), jwx.WithRequiredClaim("exp"), jwx.WithAcceptableSkew(jwt.DefaultLeeway)}
	for _, impl := range []struct {
		name   string
		verify func(string) error
	}{
		{"picatz", func(raw string) error { _, err := v.Verify(ctx, raw); return err }},
		{"jwx", func(raw string) error { _, err := jwx.ParseString(raw, opts...); return err }},
	} {
		b.Run("lib="+impl.name, func(b *testing.B) {
			for _, raw := range tokens {
				if err := impl.verify(raw); err != nil {
					b.Fatal(err)
				}
			}
			before := requests.Load()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				i := 0
				for pb.Next() {
					if err := impl.verify(tokens[i%len(tokens)]); err != nil {
						b.Error(err)
						return
					}
					i++
				}
			})
			b.StopTimer()
			if requests.Load() != before {
				b.Fatal("unexpected JWKS fetch during timed verification")
			}
		})
	}
}
