//go:build go1.27 && !fips140v1.0

package jwt_test

import (
	"context"
	"crypto/mldsa"
	"fmt"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

// The issuer and verifier agree on ML-DSA-44 before exchanging tokens.
func ExampleNew_mlDSA() {
	private, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		panic(err)
	}
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.MLDSA44}, jwt.ClaimsSet{
		jwt.Issuer:         "https://issuer.example",
		jwt.Audience:       "https://api.example",
		jwt.Subject:        "alice",
		jwt.ExpirationTime: time.Now().Add(time.Hour),
	}, private)
	if err != nil {
		panic(err)
	}
	v := jwt.Verifier{
		Keys:       jwt.Keys{{Public: private.PublicKey()}},
		Algorithms: []jwa.Algorithm{jwa.MLDSA44},
		Issuer:     "https://issuer.example",
		Audience:   "https://api.example",
	}
	verified, err := v.Verify(context.Background(), token.String())
	if err != nil {
		panic(err)
	}
	fmt.Println(verified.Claims[jwt.Subject])
	// Output: alice
}
