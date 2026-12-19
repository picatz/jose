package jwt_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

// For HS256 the issuer and verifier share a random 256-bit secret.
func ExampleNew_symmetric() {
	secret := make([]byte, 32)
	rand.Read(secret)
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.HS256},
		jwt.ClaimsSet{
			jwt.Subject:        "alice",
			jwt.Issuer:         "issuer",
			jwt.Audience:       "api",
			jwt.ExpirationTime: time.Now().Add(5 * time.Minute),
		}, secret)
	if err != nil {
		panic(err)
	}
	v := jwt.Verifier{
		Keys:       jwt.Keys{{Public: secret, Algorithm: jwa.HS256}},
		Algorithms: []jwa.Algorithm{jwa.HS256},
		Issuer:     "issuer",
		Audience:   "api",
	}
	verified, err := v.Verify(context.Background(), token.String())
	if err != nil {
		panic(err)
	}
	fmt.Println(verified.Claims[jwt.Subject])
	// Output: alice
}

// With PS256 the verifier needs only the public key.
func ExampleNew_asymmetric() {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.PS256},
		jwt.ClaimsSet{
			jwt.Subject:        "alice",
			jwt.Issuer:         "issuer",
			jwt.Audience:       "api",
			jwt.ExpirationTime: time.Now().Add(5 * time.Minute),
		}, private)
	if err != nil {
		panic(err)
	}
	v := jwt.Verifier{
		Keys:       jwt.Keys{{Public: private.Public(), Algorithm: jwa.PS256}},
		Algorithms: []jwa.Algorithm{jwa.PS256},
		Issuer:     "issuer",
		Audience:   "api",
	}
	verified, err := v.Verify(context.Background(), token.String())
	if err != nil {
		panic(err)
	}
	fmt.Println(verified.Claims[jwt.Subject])
	// Output: alice
}

// issued is the fixed clock the examples use.
var issued = time.Unix(1_700_000_000, 0)

func exampleKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
}

// Mint a token with New and verify it with a Verifier.
func Example() {
	key := exampleKey()

	token, err := jwt.New(
		header.Parameters{header.Algorithm: jwa.EdDSA, header.KeyID: "k1"},
		jwt.ClaimsSet{
			jwt.Issuer:         "https://issuer.example",
			jwt.Audience:       "https://api.example",
			jwt.Subject:        "alice",
			jwt.IssuedAt:       issued,
			jwt.ExpirationTime: issued.Add(time.Hour),
		},
		key,
	)
	if err != nil {
		panic(err)
	}

	verifier := &jwt.Verifier{
		Keys:       jwt.Keys{{ID: "k1", Public: key.Public(), Algorithm: jwa.EdDSA}},
		Algorithms: []jwa.Algorithm{jwa.EdDSA},
		Issuer:     "https://issuer.example",
		Audience:   "https://api.example",
		Now:        func() time.Time { return issued.Add(time.Minute) },
	}
	verified, err := verifier.Verify(context.Background(), token.String())
	if err != nil {
		panic(err)
	}

	fmt.Println(verified.Claims[jwt.Subject])

	// A token for another audience is refused.
	verifier.Audience = "https://other.example"
	_, err = verifier.Verify(context.Background(), token.String())
	fmt.Println(errors.Is(err, jwt.ErrClaims))
	// Output:
	// alice
	// true
}

// Parse decodes a token without verifying it, which is enough to read the
// "kid" that selects a key.
func ExampleParse() {
	token, err := jwt.New(
		header.Parameters{header.Algorithm: jwa.EdDSA, header.KeyID: "k1"},
		jwt.ClaimsSet{jwt.Subject: "alice"},
		exampleKey(),
	)
	if err != nil {
		panic(err)
	}

	decoded, err := jwt.Parse(token.String())
	if err != nil {
		panic(err)
	}
	// Use this hint only to look up a key in a trusted set.
	fmt.Println(decoded.Header[header.KeyID])
	// Output: k1
}

// Record a delegation chain in the "act" claim, newest actor first.
func ExampleClaimsSet_SetActors() {
	claims := jwt.ClaimsSet{jwt.Subject: "alice"}

	err := claims.SetActors([]jwt.Party{
		{Subject: "agent-2"},
		{Subject: "agent-1"},
	})
	if err != nil {
		panic(err)
	}

	actors, err := claims.Actors()
	if err != nil {
		panic(err)
	}
	for _, actor := range actors {
		fmt.Println(actor.Subject)
	}
	// Output:
	// agent-2
	// agent-1
}

// Bind a token to a holder's key with a "cnf" claim.
func ExampleConfirmationFor() {
	holder := exampleKey()

	claims := jwt.ClaimsSet{jwt.Subject: "alice"}
	cnf, err := jwt.ConfirmationFor(holder)
	if err != nil {
		panic(err)
	}
	claims[jwt.Confirmation] = cnf

	jkt, ok := claims.ConfirmedThumbprint()
	fmt.Println(jkt, ok)
	// Output: 9ZP03Nu8GrXPAUkbKNxHOKBzxPX83SShgFkRNK-f2lw true
}

// Carry a token through a request context.
func ExampleNewContext() {

	ctx := jwt.NewContext(context.Background(), &jwt.Token{Claims: jwt.ClaimsSet{jwt.Subject: "alice"}})

	fmt.Println(jwt.FromContext(ctx).Claims[jwt.Subject])
	fmt.Println(jwt.FromContext(context.Background()) == nil)
	// Output:
	// alice
	// true
}
