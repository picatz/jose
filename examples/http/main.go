// Command http demonstrates a typed bearer handler and a dedicated HTTPS client.
// Run it with go run ./examples/http. All traffic stays on loopback.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
)

const (
	issuer   = "https://issuer.example"
	audience = "https://api.example"
)

type claims struct {
	Subject string `json:"sub"`
	Name    string `json:"name"`
}

func welcome(public *ecdsa.PublicKey) http.Handler {
	v := jwt.TypedVerifier[claims]{
		Verifier: &jwt.Verifier{
			Keys:               jwt.Keys{{Public: public, Algorithm: jwa.ES256}},
			Algorithms:         []jwa.Algorithm{jwa.ES256},
			RequireAccessToken: true,
			Issuer:             issuer,
			Audience:           audience,
			MaxLifetime:        5 * time.Minute,
		},
		Checks: []jwt.ClaimCheck[claims]{func(_ context.Context, c claims) error {
			if c.Name == "" {
				return errors.New("missing name")
			}
			return nil
		}},
	}
	return jwthttp.RequireBearer(v, func(w http.ResponseWriter, r *http.Request, c claims) {
		// Only the account owner may see this greeting.
		if c.Subject != r.PathValue("user") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "Welcome back, %s!\n", c.Name)
	})
}

// issue simulates a trusted authorization server. The resource server
// receives only the public key and checks its own audience.
func issue(key *ecdsa.PrivateKey, claims jwt.ClaimsSet) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	token, err := jws.New(jws.Header{header.Algorithm: jwa.ES256, header.Type: "at+jwt"}, payload, key)
	if err != nil {
		return "", err
	}
	return token.String(), nil
}

func main() {
	// Only the demo issuer has the private key.
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	// In production the callback contacts the issuer using a separate client.
	cache := &jwthttp.TokenCache{
		RefreshBefore: 30 * time.Second,
		Refresh: func(context.Context) (string, time.Time, error) {
			now := time.Now().Truncate(time.Second)
			expiry := now.Add(5 * time.Minute)
			token, err := issue(private, jwt.ClaimsSet{
				jwt.Issuer: issuer, jwt.Audience: audience, jwt.Subject: "alice",
				jwt.ClientID: "storefront", jwt.ID: rand.Text(), "name": "Alice",
				jwt.IssuedAt: now.Unix(), jwt.ExpirationTime: expiry.Unix(),
			})
			return token, expiry, err
		},
	}

	mux := http.NewServeMux()
	mux.Handle("GET /users/{user}", welcome(&private.PublicKey))
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	// Trust the test certificate and send the token only to this host.
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: cache.Transport(server.Listener.Addr().String(), server.Client().Transport),
	}
	resp, err := client.Get(server.URL + "/users/alice")
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		panic(resp.Status)
	}
	if _, err := io.Copy(os.Stdout, resp.Body); err != nil {
		panic(err)
	}
}
