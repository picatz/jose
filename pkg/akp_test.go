package jose_test

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"testing"

	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwt"
)

// A provider may rotate in ML-DSA before every consumer upgrades Go.
func TestMixedAKPSet(t *testing.T) {
	data, err := os.ReadFile("testdata/rfc9964.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct{ JWK jwk.Key }
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	good, err := jwk.PublicValue(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	akp := vectors[0].JWK
	set := &jwk.Set{Keys: []jwk.Key{good, akp}}
	if _, err := jwt.KeysFromSet(set); err == nil {
		t.Fatal("published private seed accepted")
	}
	delete(akp, jwk.Priv)
	check := func(want int) {
		t.Helper()
		if err := set.Validate(); err != nil {
			t.Fatal(err)
		}
		keys, err := jwt.KeysFromSet(set)
		if err != nil || len(keys) != want {
			t.Fatalf("got %d keys, want %d: %v", len(keys), want, err)
		}
	}
	if jwa.IsAsymmetricSignature(jwa.MLDSA44) {
		check(2)
	} else {
		check(1)
	}
	akp[jwk.Algorithm] = "future-alg"
	check(1)
}
