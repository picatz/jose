package jwa_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/picatz/jose/pkg/jwa"
)

func ExampleForKey() {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	alg, err := jwa.ForKey(private)
	if err != nil {
		panic(err)
	}
	fmt.Println(alg)
	// Output: ES256
}

// Shared secrets need an explicit algorithm. The bytes alone cannot select one.
func ExampleForKey_sharedSecret() {
	secret := make([]byte, 32)
	rand.Read(secret)
	_, err := jwa.ForKey(secret)
	fmt.Println(errors.Is(err, jwa.ErrUnknownAlgorithm))
	// Output: true
}
