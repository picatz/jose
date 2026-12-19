package jose_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

func Example_quickstart() {
	const (
		issuer   = "https://issuer.example"
		audience = "https://api.example"
		keyID    = "key-1"
	)

	// The issuer keeps the private key.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	token, err := jwt.New(
		header.Parameters{header.Algorithm: jwa.Ed25519, header.KeyID: keyID},
		jwt.ClaimsSet{
			jwt.Issuer:         issuer,
			jwt.Audience:       audience,
			jwt.Subject:        "alice",
			jwt.ExpirationTime: time.Now().Add(5 * time.Minute),
		},
		private,
	)
	if err != nil {
		log.Fatal(err)
	}

	// The API uses its own trusted key and verification policy.
	verifier := jwt.Verifier{
		Keys:       jwt.Keys{{ID: keyID, Algorithm: jwa.Ed25519, Public: public}},
		Algorithms: []jwa.Algorithm{jwa.Ed25519},
		Issuer:     issuer,
		Audience:   audience,
	}
	verified, err := verifier.Verify(context.Background(), token.String())
	if err != nil {
		log.Fatal(err)
	}
	subject, err := jwt.Get[string](verified.Claims, jwt.Subject)
	if err != nil {
		log.Fatal(err)
	}
	if subject == "" {
		log.Fatal("empty subject")
	}
	fmt.Println(subject)
	// Output: alice
}
