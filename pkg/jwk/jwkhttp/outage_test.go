package jwkhttp_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwk/jwkhttp"
	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
)

func TestRotationDuringOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		issue := func(id string) (jwk.Key, string) {
			public, private, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			key, err := jwk.PublicValue(public)
			if err != nil {
				t.Fatal(err)
			}
			key[jwk.KeyID] = id
			token, err := jwt.New(header.Parameters{header.KeyID: id, header.Algorithm: jwa.Ed25519}, jwt.ClaimsSet{
				jwt.Issuer: "issuer", jwt.Audience: "api", jwt.ExpirationTime: time.Now().Add(time.Hour),
			}, private)
			if err != nil {
				t.Fatal(err)
			}
			return key, token.String()
		}
		old, first := issue("one")
		next, second := issue("two")
		calls := 0
		transport := fetchFunc(func(*http.Request) (*http.Response, error) {
			calls++
			key := old
			switch calls {
			case 2:
				return nil, errors.New("issuer offline")
			case 3:
				key = next
			}
			data, err := json.Marshal(jwk.Set{Keys: []jwk.Key{key}})
			if err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data))}, nil
		})
		source := &jwkhttp.Keys{URL: "https://issuer.example/keys", Client: &http.Client{Transport: transport}}
		v := jwt.TypedVerifier[struct{}]{Verifier: &jwt.Verifier{
			Keys: source, Issuer: "issuer", Audience: "api", Algorithms: []jwa.Algorithm{jwa.Ed25519},
		}}
		handler := jwthttp.RequireBearer(v, func(w http.ResponseWriter, _ *http.Request, _ struct{}) { w.WriteHeader(http.StatusNoContent) })
		request := func(raw string, status int, challenge string) {
			t.Helper()
			r := httptest.NewRequest(http.MethodGet, "https://api.example/", nil)
			jwthttp.SetBearerToken(r, raw)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != status || w.Header().Get("WWW-Authenticate") != challenge {
				t.Errorf("got %d %v, want %d %q", w.Code, w.Header(), status, challenge)
			}
		}
		request(first, http.StatusNoContent, "")
		time.Sleep(jwkhttp.DefaultRefetchInterval)
		request(second, http.StatusServiceUnavailable, "")
		if _, err := v.Verify(t.Context(), second); !errors.Is(err, jwt.ErrKeysUnavailable) || !errors.Is(err, jwkhttp.ErrFetch) || errors.Is(err, jwt.ErrInvalidToken) {
			t.Errorf("missing key during outage: %v", err)
		}
		request(first, http.StatusNoContent, "")
		time.Sleep(jwkhttp.DefaultRefetchInterval)
		request(second, http.StatusNoContent, "")
		request(first, http.StatusUnauthorized, `Bearer error="invalid_token"`)
		if calls != 3 {
			t.Errorf("got %d fetches, want 3", calls)
		}
	})
}
