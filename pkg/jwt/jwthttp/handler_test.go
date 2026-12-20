package jwthttp_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
)

type identity struct {
	Subject string `json:"sub"`
}

func requireSubject(_ context.Context, c identity) error {
	if c.Subject == "" {
		return errors.New("missing subject")
	}
	return nil
}

func ExampleRequireBearer() {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	payload, err := json.Marshal(jwt.ClaimsSet{
		jwt.Subject: "alice", jwt.Issuer: "https://issuer.example", jwt.Audience: "orders",
		jwt.ExpirationTime: time.Now().Add(time.Minute).Unix(),
	})
	if err != nil {
		panic(err)
	}
	token, err := jws.New(jws.Header{header.Algorithm: jwa.Ed25519, header.Type: "orders+jwt"}, payload, key)
	if err != nil {
		panic(err)
	}

	v := jwt.TypedVerifier[identity]{
		Verifier: &jwt.Verifier{
			Keys:       jwt.Keys{{Public: pub, Algorithm: jwa.Ed25519}},
			Algorithms: []jwa.Algorithm{jwa.Ed25519}, Types: []string{"orders+jwt"},
			Issuer: "https://issuer.example", Audience: "orders",
		},
		Checks: []jwt.ClaimCheck[identity]{requireSubject},
	}
	mux := http.NewServeMux()
	mux.Handle("GET /users/{id}", jwthttp.RequireBearer(v, func(w http.ResponseWriter, r *http.Request, c identity) {
		if c.Subject != r.PathValue("id") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(w, c.Subject)
	}))
	for _, id := range []string{"alice", "bob"} {
		r := httptest.NewRequest(http.MethodGet, "https://api.example/users/"+id, nil)
		jwthttp.SetBearerToken(r, token.String())
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		fmt.Printf("%d %q\n", w.Code, w.Body.String())
	}
	// Output:
	// 200 "alice"
	// 403 ""
}

func TestRequireBearer(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(extra jwt.ClaimsSet) string {
		c := jwt.ClaimsSet{jwt.Subject: "alice", jwt.Issuer: "iss", jwt.Audience: "api", jwt.ExpirationTime: time.Now().Add(time.Minute)}
		maps.Copy(c, extra)
		token, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519}, c, key)
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + token.String()
	}
	valid := sign(nil)
	v := jwt.TypedVerifier[identity]{Verifier: &jwt.Verifier{
		Keys: jwt.Keys{{Public: pub, Algorithm: jwa.Ed25519}}, Algorithms: []jwa.Algorithm{jwa.Ed25519}, Issuer: "iss", Audience: "api",
	}, Checks: []jwt.ClaimCheck[identity]{requireSubject}}
	down := *v.Verifier
	down.Keys = jwt.KeySourceFunc(func(context.Context, string) ([]jwt.Key, error) { return nil, errors.New("private backend details") })
	unavailable := jwt.TypedVerifier[identity]{Verifier: &down}
	offline := jwt.TypedVerifier[identity]{Verifier: v.Verifier, Checks: []jwt.ClaimCheck[identity]{
		func(context.Context, identity) error {
			return fmt.Errorf("%w: private revocation service details", jwt.ErrCheckUnavailable)
		},
	}}
	const invalid = `Bearer error="invalid_token"`
	for _, tc := range []struct {
		name      string
		auth      []string
		verifier  jwt.TypedVerifier[identity]
		status    int
		challenge string
	}{
		{"valid", []string{valid}, v, 200, ""},
		{"absent", nil, v, 401, "Bearer"},
		{"other scheme", []string{"Basic abcd"}, v, 401, "Bearer"},
		{"duplicate", []string{valid, valid}, v, 400, `Bearer error="invalid_request"`},
		{"malformed", []string{"Bearer abc"}, v, 401, invalid},
		{"audience", []string{sign(jwt.ClaimsSet{jwt.Audience: "elsewhere"})}, v, 401, invalid},
		{"check", []string{sign(jwt.ClaimsSet{jwt.Subject: ""})}, v, 401, invalid},
		{"bound", []string{sign(jwt.ClaimsSet{jwt.Confirmation: map[string]string{"jkt": "holder"}})}, v, 401, invalid},
		{"check unavailable", []string{valid}, offline, 503, ""},
		{"backend", []string{valid}, unavailable, 503, ""},
		{"configuration", []string{valid}, jwt.TypedVerifier[identity]{}, 500, ""},
		{"canceled", []string{valid}, v, 503, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.name == "canceled" {
				cancel()
			}
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://api.example/?access_token="+strings.TrimPrefix(valid, "Bearer "), nil)
			r.Header["Authorization"] = tc.auth
			w := httptest.NewRecorder()
			called := false
			jwthttp.RequireBearer(tc.verifier, func(w http.ResponseWriter, req *http.Request, c identity) {
				called = true
				if req != r || c.Subject != "alice" {
					t.Fatal("wrong request or claims")
				}
			}).ServeHTTP(w, r)
			if called != (tc.status == 200) || w.Code != tc.status || w.Header().Get("WWW-Authenticate") != tc.challenge || w.Body.Len() != 0 {
				t.Fatalf("called=%v status=%d headers=%v body length=%d", called, w.Code, w.Header(), w.Body.Len())
			}
		})
	}
}

func ExampleVerifyAuthorization() {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519}, jwt.ClaimsSet{
		jwt.Subject: "alice", jwt.Issuer: "https://issuer.example", jwt.Audience: "orders",
		jwt.ExpirationTime: time.Now().Add(time.Minute),
	}, key)
	if err != nil {
		panic(err)
	}

	v := jwt.TypedVerifier[identity]{
		Verifier: &jwt.Verifier{
			Keys:       jwt.Keys{{Public: pub, Algorithm: jwa.Ed25519}},
			Algorithms: []jwa.Algorithm{jwa.Ed25519},
			Issuer:     "https://issuer.example", Audience: "orders",
		},
		Checks: []jwt.ClaimCheck[identity]{requireSubject},
	}
	// Pass the complete list from RPC metadata, preserving duplicates.
	value := "Bearer " + token.String()
	c, err := jwthttp.VerifyAuthorization(context.Background(), v, []string{value})
	if err != nil {
		panic(err)
	}
	fmt.Println(c.Subject)
	_, err = jwthttp.VerifyAuthorization(context.Background(), v, []string{value, value})
	fmt.Println(errors.Is(err, jwthttp.ErrNoBearerToken))
	// Output:
	// alice
	// true
}

func TestVerifyAuthorization(t *testing.T) {
	v := jwt.TypedVerifier[*identity]{}
	for _, values := range [][]string{nil, {}, {"Basic abc"}, {"Bearer abc", "Bearer abc"}, {"Bearer a,b"}} {
		if got, err := jwthttp.VerifyAuthorization(t.Context(), v, values); got != nil || !errors.Is(err, jwthttp.ErrNoBearerToken) {
			t.Fatalf("VerifyAuthorization(%q) = %v, %v", values, got, err)
		}
	}
}
