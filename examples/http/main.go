// Command http demonstrates a typed bearer handler and a dedicated HTTPS client.
// Run it with go run ./examples/http. All traffic stays on loopback.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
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
			Keys:        jwt.Keys{{Public: public, Algorithm: jwa.ES256}},
			Algorithms:  []jwa.Algorithm{jwa.ES256},
			Types:       []string{"JWT"},
			Issuer:      issuer,
			Audience:    audience,
			MaxLifetime: 5 * time.Minute,
		},
		Checks: []jwt.ClaimCheck[claims]{func(_ context.Context, c claims) error {
			if c.Subject == "" || c.Name == "" {
				return errors.New("missing identity")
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

func main() {
	// Only the demo issuer has the private key.
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	now := time.Now()
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.ES256}, jwt.ClaimsSet{
		jwt.Issuer: issuer, jwt.Audience: audience, jwt.Subject: "alice",
		jwt.IssuedAt: now, jwt.ExpirationTime: now.Add(5 * time.Minute), "name": "Alice",
	}, private)
	if err != nil {
		panic(err)
	}

	mux := http.NewServeMux()
	mux.Handle("GET /users/{user}", welcome(&private.PublicKey))
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	// Trust the test certificate and send the token only to this host.
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &jwthttp.Transport{
			Host:  server.Listener.Addr().String(),
			Base:  server.Client().Transport,
			Token: func(context.Context) (string, error) { return token.String(), nil },
		},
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
