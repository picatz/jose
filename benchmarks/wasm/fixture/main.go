// Command fixture issues short-lived synthetic JWTs once per comparison.
// Only public keys and signed tokens leave the native process.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwt"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func main() {
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	emit(jwa.ES256, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)))
	emit(jwa.RS256, must(rsa.GenerateKey(rand.Reader, 2048)))
	emit(jwa.EdDSA, ed)
	emit(jwa.MLDSA44, must(mldsa.GenerateKey(mldsa.MLDSA44())))
	emit(jwa.MLDSA65, must(mldsa.GenerateKey(mldsa.MLDSA65())))
	emit(jwa.MLDSA87, must(mldsa.GenerateKey(mldsa.MLDSA87())))
}

func emit(alg jwa.Algorithm, key crypto.Signer) {
	now := time.Now().Truncate(time.Second)
	claims := jwt.ClaimsSet{
		jwt.Subject: "alice", jwt.Issuer: "https://issuer.example",
		jwt.Audience:       []string{"https://api.example", "https://other.example"},
		jwt.IssuedAt:       now.Add(-time.Minute),
		jwt.ExpirationTime: now.Add(5 * time.Minute),
		jwt.ID:             "df5a28b8-37ed-48c4-8611-28c4690b50d9",
		"client_id":        "orders-app", "scope": "openid profile orders:read", "roles": []string{"reader", "operator"},
	}
	sign := func() string {
		return must(jwt.New(header.Parameters{header.Algorithm: alg, header.KeyID: "current"}, claims, key)).String()
	}
	pub := base64.RawURLEncoding.EncodeToString(must(x509.MarshalPKIXPublicKey(key.Public())))
	j := must(json.Marshal(must(jwk.PublicValue(key.Public()))))
	fmt.Print(alg, " ", pub, " ", base64.RawURLEncoding.EncodeToString(j), " ", sign())
	for _, change := range []struct {
		name  string
		value any
	}{
		{jwt.Issuer, "other"}, {jwt.Audience, "other"}, {jwt.ExpirationTime, now.Add(-45 * time.Second)}, {jwt.ExpirationTime, nil},
	} {
		original := claims[change.name]
		if change.value == nil {
			delete(claims, change.name)
		} else {
			claims[change.name] = change.value
		}
		fmt.Print(" ", sign())
		claims[change.name] = original
	}
	fmt.Println()
}
