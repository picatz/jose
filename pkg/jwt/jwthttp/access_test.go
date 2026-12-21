package jwthttp_test

import (
	"crypto/ed25519"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
)

// The verifier checks token validity. The handler checks the permission
// needed for this resource, matching whole scope tokens.
func ExampleRequireBearer_accessToken() {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	type access struct {
		Scope string `json:"scope"`
	}
	v := jwt.TypedVerifier[access]{Verifier: &jwt.Verifier{
		Keys:       jwt.Keys{{Public: pub, Algorithm: jwa.Ed25519}},
		Algorithms: []jwa.Algorithm{jwa.Ed25519},
		Issuer:     "https://issuer.example", Audience: "orders", RequireAccessToken: true,
	}}
	orders := jwthttp.RequireBearer(v, func(w http.ResponseWriter, r *http.Request, c access) {
		for scope := range strings.SplitSeq(c.Scope, " ") {
			if scope == "orders:read" {
				w.WriteHeader(http.StatusOK)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="orders:read"`)
		w.WriteHeader(http.StatusForbidden)
	})

	// Simulate the issuer and a client for each request.
	now := time.Now()
	for i, scope := range []string{"profile orders:read", "orders:read-all", "orders:read  profile"} {
		payload, err := json.Marshal(jwt.ClaimsSet{
			jwt.Issuer: "https://issuer.example", jwt.Audience: "orders", jwt.Subject: "alice",
			jwt.ClientID: "shop", jwt.ID: fmt.Sprint(i), jwt.Scope: scope,
			jwt.IssuedAt: now.Unix(), jwt.ExpirationTime: now.Add(time.Minute).Unix(),
		})
		if err != nil {
			panic(err)
		}
		token, err := jws.New(jws.Header{header.Algorithm: jwa.Ed25519, header.Type: "at+jwt"}, payload, key)
		if err != nil {
			panic(err)
		}
		r := httptest.NewRequest(http.MethodGet, "https://api.example/orders", nil)
		jwthttp.SetBearerToken(r, token.String())
		w := httptest.NewRecorder()
		orders.ServeHTTP(w, r)
		fmt.Println(w.Code)
	}
	// Output:
	// 200
	// 403
	// 401
}
