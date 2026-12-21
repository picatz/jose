package jwt_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

// During a migration, issue with a new key and keep the old verification
// key only until outstanding tokens expire, including clock skew.
func ExampleVerifier_algorithms() {
	generate := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		return k
	}
	old, current := generate(), generate()
	v := jwt.Verifier{
		Issuer: "https://issuer.example", Audience: "orders",
		Algorithms: []jwa.Algorithm{jwa.RS256, jwa.PS256},
		Keys: jwt.Keys{
			{ID: "old", Algorithm: jwa.RS256, Public: old.Public()},
			{ID: "current", Algorithm: jwa.PS256, Public: current.Public()},
		},
	}
	verify := func(id string, alg jwa.Algorithm, key *rsa.PrivateKey) error {
		token, err := jwt.New(header.Parameters{header.Algorithm: alg, header.KeyID: id}, jwt.ClaimsSet{
			jwt.Issuer: v.Issuer, jwt.Audience: v.Audience, jwt.ExpirationTime: time.Now().Add(time.Minute),
		}, key)
		if err != nil {
			panic(err)
		}
		_, err = v.Verify(context.Background(), token.String())
		return err
	}
	fmt.Println(verify("old", jwa.RS256, old) == nil)
	fmt.Println(verify("current", jwa.PS256, current) == nil)
	// Both algorithms are allowed, but only PS256 may use the current key.
	fmt.Println(errors.Is(verify("current", jwa.RS256, current), jwt.ErrSignature))
	fmt.Println(errors.Is(verify("old", jwa.PS256, old), jwt.ErrSignature))
	// Output:
	// true
	// true
	// true
	// true
}
