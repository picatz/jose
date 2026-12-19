package jwa_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
