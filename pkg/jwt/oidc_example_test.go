package jwt_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

// This OpenID Connect client requests a nonce in the authorization code
// flow. After checking state and exchanging the code with PKCE, it takes
// the nonce from the consumed login transaction. It trusts no other audience.
func ExampleVerifier_idToken() {
	const issuer, clientID = "https://issuer.example", "web"
	nonce := rand.Text()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	// Simulate the provider's signed ID token.
	now := time.Now()
	id, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519, header.KeyID: "current"}, jwt.ClaimsSet{
		jwt.Issuer: issuer, jwt.Audience: clientID, jwt.Subject: "alice",
		jwt.IssuedAt: now, jwt.ExpirationTime: now.Add(5 * time.Minute), "nonce": nonce,
	}, private)
	if err != nil {
		panic(err)
	}

	// The client requires a known key ID in this issuer's trusted key set.
	keys := map[string][]jwt.Key{"current": {{ID: "current", Public: public, Algorithm: jwa.Ed25519}}}
	v := jwt.Verifier{
		MaxLifetime: 5 * time.Minute,
		Issuer:      issuer, Audience: clientID, Algorithms: []jwa.Algorithm{jwa.Ed25519},
		Keys: jwt.KeySourceFunc(func(ctx context.Context, kid string) ([]jwt.Key, error) {
			return keys[kid], ctx.Err()
		}),
	}
	token, err := v.Verify(context.Background(), id.String())
	if err != nil {
		panic(err)
	}
	subject, err := loginSubject(token.Claims, clientID, nonce)
	if err != nil {
		panic(err)
	}
	// Identify accounts by the pair (issuer, subject).
	fmt.Println(issuer, subject)
	// Output: https://issuer.example alice
}

// loginSubject checks the client's additional requirements after verification.
func loginSubject(c jwt.ClaimsSet, clientID, nonce string) (string, error) {
	invalid := errors.New("invalid ID token")
	sub, err := jwt.Get[string](c, jwt.Subject)
	if err != nil || sub == "" {
		return "", invalid
	}
	if _, err := jwt.Get[int64](c, jwt.IssuedAt); err != nil {
		return "", invalid
	}
	if got, err := jwt.Get[string](c, "nonce"); err != nil || nonce == "" || got != nonce {
		return "", invalid
	}
	aud, err := c.Audiences()
	if err != nil || len(aud) != 1 || aud[0] != clientID {
		return "", invalid
	}
	azp, err := jwt.Get[string](c, "azp")
	if !errors.Is(err, jwt.ErrClaimNotFound) && (err != nil || azp != clientID) {
		return "", invalid
	}
	return sub, nil
}
