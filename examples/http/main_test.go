package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/jwt"
)

func Example() {
	main()
	// Output: Welcome back, Alice!
}

func TestWelcome(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	handler := welcome(&key.PublicKey)
	now := time.Now()
	for _, tc := range []struct {
		name, user string
		edit       func(jwt.ClaimsSet)
		want       int
	}{
		{"owner", "alice", nil, http.StatusOK},
		{"other account", "bob", nil, http.StatusForbidden},
		{"missing client", "alice", func(c jwt.ClaimsSet) { delete(c, jwt.ClientID) }, http.StatusUnauthorized},
		{"missing name", "alice", func(c jwt.ClaimsSet) { delete(c, "name") }, http.StatusUnauthorized},
		{"wrong type", "alice", func(c jwt.ClaimsSet) { c["name"] = 42 }, http.StatusUnauthorized},
		{"wrong audience", "alice", func(c jwt.ClaimsSet) { c[jwt.Audience] = "other" }, http.StatusUnauthorized},
		{"long lifetime", "alice", func(c jwt.ClaimsSet) { c[jwt.ExpirationTime] = now.Add(time.Hour).Unix() }, http.StatusUnauthorized},
		{"bound", "alice", func(c jwt.ClaimsSet) { c[jwt.Confirmation] = map[string]string{"jkt": "example"} }, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := jwt.ClaimsSet{
				jwt.Issuer: issuer, jwt.Audience: audience, jwt.Subject: "alice",
				jwt.ID: "id", jwt.ClientID: "storefront",
				jwt.IssuedAt: now.Unix(), jwt.ExpirationTime: now.Add(time.Minute).Unix(), "name": "Alice",
			}
			if tc.edit != nil {
				tc.edit(c)
			}
			token, err := issue(key, c)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodGet, "/users/"+tc.user, nil)
			r.SetPathValue("user", tc.user)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d", w.Code, tc.want)
			}
		})
	}
}
