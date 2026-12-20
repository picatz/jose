package jwt_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json/v2"
	"strconv"
	"testing"

	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwt"
)

// Measure the local work of refreshing a rotating issuer's verification keys.
func BenchmarkJWKS(b *testing.B) {
	var set jwk.Set
	for i := range 8 {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		v, err := jwk.PublicValue(key)
		if err != nil {
			b.Fatal(err)
		}
		v[jwk.KeyID] = strconv.Itoa(i)
		v[jwk.PublicKeyUse] = "sig"
		v[jwk.Algorithm] = "ES256"
		set.Keys = append(set.Keys, v)
	}
	data, err := json.Marshal(set)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("PublicKey", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := jwk.PublicKey(set.Keys[0]); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Refresh", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			parsed, err := jwk.ParseSet(data)
			if err != nil {
				b.Fatal(err)
			}
			if err := parsed.Validate(); err != nil {
				b.Fatal(err)
			}
			if keys, err := jwt.KeysFromSet(parsed); err != nil || len(keys) != len(set.Keys) {
				b.Fatalf("got %d keys: %v", len(keys), err)
			}
		}
	})
}
