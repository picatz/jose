package jwkhttp_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwk/jwkhttp"
)

// Keys fetches a configured issuer's public keys on first use.
// This example serves a JWK Set on loopback in place of the issuer.
func ExampleKeys() {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	key, err := jwk.PublicValue(public)
	if err != nil {
		panic(err)
	}
	key[jwk.KeyID] = "signing-1"
	set := jwk.Set{Keys: []jwk.Key{key}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwk-set+json")
		if err := json.NewEncoder(w).Encode(set); err != nil {
			http.Error(w, "encoding failed", http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	source := &jwkhttp.Keys{URL: server.URL}
	keys, err := source.Keys(context.Background(), "signing-1")
	if err != nil {
		panic(err)
	}
	for _, key := range keys {
		fmt.Println(key.ID)
	}
	// Output: signing-1
}
