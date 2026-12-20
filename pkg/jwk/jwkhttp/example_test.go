package jwkhttp_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwk/jwkhttp"
	"github.com/picatz/jose/pkg/jwt"
)

// Keys fetches a configured issuer's public keys on first use.
// This example serves a JWK Set on loopback in place of the issuer.
func ExampleKeys() {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	key, err := jwk.PublicValue(public)
	if err != nil {
		panic(err)
	}
	key[jwk.KeyID] = "signing-1"
	set := jwk.Set{Keys: []jwk.Key{key}}
	var fetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/jwk-set+json")
		if err := json.NewEncoder(w).Encode(set); err != nil {
			http.Error(w, "encoding failed", http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	// Reuse one key source across requests to the same issuer.
	source := &jwkhttp.Keys{URL: server.URL, MaxStale: -1}
	verifier := jwt.Verifier{
		Keys:       source,
		Algorithms: []jwa.Algorithm{jwa.Ed25519},
		Issuer:     "https://issuer.example",
		Audience:   "https://api.example",
	}
	for _, subject := range []string{"alice", "bob"} {
		token, err := jwt.New(header.Parameters{
			header.Algorithm: jwa.Ed25519, header.KeyID: "signing-1",
		}, jwt.ClaimsSet{
			jwt.Issuer: "https://issuer.example", jwt.Audience: "https://api.example",
			jwt.Subject: subject, jwt.ExpirationTime: time.Now().Add(time.Minute),
		}, private)
		if err != nil {
			panic(err)
		}
		verified, err := verifier.Verify(context.Background(), token.String())
		if err != nil {
			panic(err)
		}
		fmt.Println(verified.Claims[jwt.Subject])
	}
	// A health check can inspect the last refresh without issuing a request.
	status := source.Status()
	fmt.Println("Last refresh succeeded:", !status.LastSuccess.IsZero() && status.LastError == nil)
	fmt.Println("JWKS requests:", fetches.Load())
	// Output:
	// alice
	// bob
	// Last refresh succeeded: true
	// JWKS requests: 1
}
