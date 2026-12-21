package jwt_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
)

func TestVerifierMaxLifetime(t *testing.T) {
	f := newVerifierFixture(t)
	now := float64(verifierNow.Unix())
	for _, tc := range []struct {
		name     string
		iat, exp float64
		accept   bool
	}{
		{"limit", now, now + 300, true},
		{"fraction", now + 0.5, now + 300.5, true},
		{"over by fraction", now, now + 300.5, false},
		{"missing iat", -1, now + 1, false},
		{"missing exp", now, -1, false},
		{"zero", now, now, false},
		{"reversed", now + 1, now, false},
		{"long lived", now, 253402300799, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := *f.verifier
			v.MaxLifetime = 5 * time.Minute
			raw := f.sign(t, func(_ jws.Header, c map[string]any) {
				delete(c, jwt.IssuedAt)
				delete(c, jwt.ExpirationTime)
				if tc.iat >= 0 {
					c[jwt.IssuedAt] = tc.iat
				}
				if tc.exp >= 0 {
					c[jwt.ExpirationTime] = tc.exp
				}
			})
			got, err := v.Verify(t.Context(), raw)
			if tc.accept {
				if err != nil {
					t.Fatal(err)
				}
			} else if got != nil || !errors.Is(err, jwt.ErrInvalidToken) || !errors.Is(err, jwt.ErrClaims) {
				t.Fatalf("token present = %t, err = %v", got != nil, err)
			}
		})
	}
	for _, limit := range []time.Duration{-1, time.Minute} {
		v := *f.verifier
		v.MaxLifetime, v.AllowNoExpiry = limit, limit > 0
		if _, err := v.Verify(t.Context(), f.sign(t, nil)); err == nil || errors.Is(err, jwt.ErrInvalidToken) {
			t.Fatalf("configuration error = %v", err)
		}
	}
}

// This API accepts short-lived JWT access tokens for one OAuth client.
// The handler checks resource permissions separately.
func ExampleVerifier_shortLived() {
	key := exampleKey()
	now := time.Now()
	payload, err := json.Marshal(jwt.ClaimsSet{
		jwt.Issuer: "https://issuer.example", jwt.Audience: "orders", jwt.Subject: "alice",
		jwt.IssuedAt: now.Unix(), jwt.ExpirationTime: now.Add(2 * time.Minute).Unix(),
		jwt.ID: "example-id", "client_id": "storefront",
	})
	if err != nil {
		panic(err)
	}
	token, err := jws.New(jws.Header{header.Algorithm: jwa.Ed25519, header.Type: "at+jwt"}, payload, key)
	if err != nil {
		panic(err)
	}

	type access struct {
		Subject string `json:"sub"`
		Client  string `json:"client_id"`
		ID      string `json:"jti"`
	}
	v := jwt.TypedVerifier[access]{
		Verifier: &jwt.Verifier{
			Issuer: "https://issuer.example", Audience: "orders", Types: []string{"at+jwt"},
			Keys:       jwt.Keys{{Public: key.Public(), Algorithm: jwa.Ed25519}},
			Algorithms: []jwa.Algorithm{jwa.Ed25519}, MaxLifetime: 5 * time.Minute,
		},
		Checks: []jwt.ClaimCheck[access]{func(_ context.Context, c access) error {
			if c.Subject == "" || c.ID == "" || c.Client != "storefront" {
				return errors.New("unexpected access token claims")
			}
			return nil
		}},
	}
	c, err := v.VerifyBearer(context.Background(), token.String())
	if err != nil {
		panic(err)
	}
	fmt.Println(c.Subject)
	// Output: alice
}
