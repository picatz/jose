package jwe_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwe"
	"github.com/picatz/jose/pkg/jwt"
)

// Sign first, then encrypt the compact JWT to a separate recipient key
// (RFC 7519 §§5.2 and 11.2). Only the inner signature identifies the issuer.
func ExampleDecrypter_nestedJWT() {
	issuer, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	recipient, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	signed, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519}, jwt.ClaimsSet{
		jwt.Issuer: "https://issuer.example", jwt.Audience: "orders", jwt.Subject: "alice",
		jwt.ExpirationTime: time.Now().Add(time.Minute),
	}, signer)
	if err != nil {
		panic(err)
	}
	wire, err := jwe.Encrypt(header.Parameters{
		header.Algorithm: jwa.ECDHES, header.EncryptionAlgorithm: jwa.A256GCM,
		header.ContentType: "JWT",
	}, []byte(signed.String()), recipient.PublicKey())
	if err != nil {
		panic(err)
	}

	// Configure both keys independently of the received message.
	subject, err := nestedSubject(context.Background(), wire, recipient, issuer)
	if err != nil {
		panic(err)
	}
	fmt.Println(subject)
	// Output: alice
}

// This application accepts exactly one encrypted layer and one signed JWT.
// It permits no replicated identity claims in the outer header.
func nestedSubject(ctx context.Context, wire string, recipient *ecdh.PrivateKey, issuer ed25519.PublicKey) (string, error) {
	invalid := errors.New("invalid encrypted identity")
	if len(wire) > 32<<10 {
		return "", invalid
	}
	d := jwe.Decrypter{Key: recipient, Algorithms: []jwa.Algorithm{jwa.ECDHES}, Encryptions: []jwa.ContentEncryption{jwa.A256GCM}}
	raw, outer, err := d.Decrypt(wire)
	if err != nil || outer.Header[header.ContentType] != "JWT" {
		return "", invalid
	}
	for _, name := range []string{jwt.Issuer, jwt.Subject, jwt.Audience} {
		if outer.Header.Has(name) {
			return "", invalid
		}
	}
	v := jwt.Verifier{
		Issuer: "https://issuer.example", Audience: "orders", Types: []string{"JWT"},
		Algorithms: []jwa.Algorithm{jwa.Ed25519}, Keys: jwt.Keys{{Public: issuer, Algorithm: jwa.Ed25519}},
	}
	inner, err := v.Verify(ctx, string(raw))
	if err != nil || inner.Header.Has(header.ContentType) {
		return "", invalid
	}
	subject, err := jwt.Get[string](inner.Claims, jwt.Subject)
	if err != nil || subject == "" {
		return "", invalid
	}
	return subject, nil
}

func TestNestedSubject(t *testing.T) {
	issuer, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519}, jwt.ClaimsSet{
		jwt.Issuer: "https://issuer.example", jwt.Audience: "orders", jwt.Subject: "alice",
		jwt.ExpirationTime: time.Now().Add(time.Minute),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		h       header.Parameters
		payload string
		trusted ed25519.PublicKey
	}{
		{"missing type", header.Parameters{}, signed.String(), issuer},
		{"wrong type", header.Parameters{header.ContentType: "text/plain"}, signed.String(), issuer},
		{"replicated claim", header.Parameters{header.ContentType: "JWT", jwt.Subject: "alice"}, signed.String(), issuer},
		{"unsigned", header.Parameters{header.ContentType: "JWT"}, `{"sub":"alice"}`, issuer},
		{"other issuer key", header.Parameters{header.ContentType: "JWT"}, signed.String(), other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.h[header.Algorithm] = jwa.ECDHES
			tc.h[header.EncryptionAlgorithm] = jwa.A256GCM
			wire, err := jwe.Encrypt(tc.h, []byte(tc.payload), recipient.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			if sub, err := nestedSubject(t.Context(), wire, recipient, tc.trusted); sub != "" || err == nil {
				t.Fatalf("subject %q, error %v", sub, err)
			}
		})
	}
}
