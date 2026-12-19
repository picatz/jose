package jwtchain_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/picatz/jose/pkg/dpop"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwtchain"
)

// An issuer grants an agent broad access; the agent hands a sub-agent a
// five-minute, read-only slice of it without asking the issuer, and the
// API checks the whole chain plus the sub-agent's DPoP proof.
func Example() {
	issuerPublic, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	agent, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	subAgent, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	// The issuer mints an ordinary JWT bound to the agent's key.
	cnf, err := jwt.ConfirmationFor(agent.Public())
	if err != nil {
		panic(err)
	}
	claims, err := json.Marshal(jwt.ClaimsSet{
		jwt.Issuer:         "https://issuer.example",
		jwt.Subject:        "alice",
		jwt.Audience:       "https://api.example",
		jwt.Scope:          "vault:read vault:write",
		jwt.ExpirationTime: time.Now().Add(time.Hour).Unix(),
		jwt.Confirmation:   cnf,
	})
	if err != nil {
		panic(err)
	}
	root, err := jws.New(jws.Header{header.Algorithm: jwa.EdDSA, header.Type: "at+jwt"}, claims, issuer)
	if err != nil {
		panic(err)
	}

	// The agent narrows it for the sub-agent, offline.
	parent, err := jwtchain.Parse(root.String())
	if err != nil {
		panic(err)
	}
	chain, err := jwtchain.Derive(parent, agent, jwtchain.Restriction{
		Expiry:  time.Now().Add(5 * time.Minute),
		Scope:   []string{"vault:read"},
		Caveats: []string{"item:github-token"},
		Holder:  subAgent.Public(),
	})
	if err != nil {
		panic(err)
	}
	token := chain.String()

	// The sub-agent calls the API with the chain and a DPoP proof.
	proofs, err := dpop.NewSigner(subAgent)
	if err != nil {
		panic(err)
	}
	proof, err := proofs.Proof(http.MethodGet, "https://api.example/items/github-token", dpop.ProofOptions{AccessToken: token})
	if err != nil {
		panic(err)
	}

	// The API verifies the root as it would any token from the issuer.
	policy := &jwtchain.Policy{
		Root: jwtchain.RootVerifier(&jwt.Verifier{
			Keys:       jwt.Keys{{Public: issuerPublic}},
			Algorithms: []jwa.Algorithm{jwa.EdDSA},
			Types:      []string{"at+jwt"},
			Issuer:     "https://issuer.example",
			Audience:   "https://api.example",
		}),
		Audience: "https://api.example",
		Caveat: func(_ context.Context, caveat string) error {
			if caveat != "item:github-token" {
				return fmt.Errorf("unknown caveat")
			}
			return nil
		},
	}
	verified, err := policy.Verify(context.Background(), token)
	if err != nil {
		panic(err)
	}
	// Reuse the replay cache across requests to this API.
	verifier := dpop.Verifier{Algorithms: []jwa.Algorithm{jwa.ES256}, Replay: dpop.NewMemoryReplayCache(1000, nil)}
	_, err = verifier.Verify(context.Background(), proof, dpop.Request{
		Method:      http.MethodGet,
		URI:         "https://api.example/items/github-token",
		AccessToken: token,
		Thumbprint:  verified.Holder,
	})
	if err != nil {
		panic(err)
	}
	fmt.Println("proof verified")
	fmt.Println("subject:", verified.Subject)
	fmt.Println("scope:", strings.Join(verified.Scope, " "))
	fmt.Println("can write:", verified.HasScope("vault:write"))
	fmt.Println("links:", chain.Links())
	// Output:
	// proof verified
	// subject: alice
	// scope: vault:read
	// can write: false
	// links: 1
}
