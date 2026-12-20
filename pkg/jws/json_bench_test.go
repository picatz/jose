package jws_test

import (
	"testing"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
)

func BenchmarkVerifyJSON(b *testing.B) {
	key := make([]byte, 32)
	signer := jws.JSONSigner{Protected: jws.Header{header.Algorithm: jwa.HS256}, Key: key}
	other := signer
	otherKey := make([]byte, 32)
	otherKey[0] = 1
	other.Key = otherKey
	signed, err := jws.SignJSON(make([]byte, 4096), other, signer)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if i, err := signed.Verify(key, jwa.HS256); err != nil || i != 1 {
			b.Fatalf("signature %d: %v", i, err)
		}
	}
}
