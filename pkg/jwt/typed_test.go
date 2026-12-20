package jwt_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
)

// The verifier checks the issuer, audience and lifetime. This application
// also requires an explicit suspension status and a reader role.
func ExampleVerifyAs() {
	type Claims struct {
		Subject   string           `json:"sub"`
		Roles     []string         `json:"roles"`
		Suspended *bool            `json:"suspended"`
		Audiences jwt.AudienceList `json:"aud"`
	}
	key := exampleKey()
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519}, jwt.ClaimsSet{
		jwt.Subject: "alice", jwt.Issuer: "https://issuer.example", jwt.Audience: "orders",
		jwt.ExpirationTime: issued.Add(time.Minute), "roles": []string{"reader"}, "suspended": false,
	}, key)
	if err != nil {
		panic(err)
	}
	v := jwt.Verifier{
		Issuer:     "https://issuer.example",
		Audience:   "orders",
		Keys:       jwt.Keys{{Algorithm: jwa.Ed25519, Public: key.Public()}},
		Algorithms: []jwa.Algorithm{jwa.Ed25519},
		Now:        func() time.Time { return issued },
	}
	c, err := jwt.VerifyAs[Claims](context.Background(), &v, token.String())
	if err != nil {
		panic(err)
	}
	if c.Subject == "" || c.Suspended == nil || *c.Suspended || !slices.Contains(c.Roles, "reader") {
		fmt.Println("forbidden")
		return
	}
	fmt.Println(c.Subject, c.Audiences)
	// Output: alice [orders]
}

type appClaims struct {
	ID       uint64           `json:"id"`
	Roles    []string         `json:"roles"`
	Audience jwt.AudienceList `json:"aud"`
	Enabled  *bool            `json:"enabled"`
	Exp      float64          `json:"exp"`
}

func TestVerifyAs(t *testing.T) {
	f := newVerifierFixture(t)
	const id = uint64(1<<63 + 1)
	for _, aud := range []any{f.verifier.Audience, []string{f.verifier.Audience}} {
		raw := f.sign(t, func(_ jws.Header, c map[string]any) {
			c["id"], c["enabled"], c["aud"] = id, false, aud
			c["exp"] = float64(verifierNow.Unix()) + 9.5
			c["roles"] = []string{"reader"}
			c["Roles"] = []string{"admin"}
		})
		got, err := jwt.VerifyAs[appClaims](t.Context(), f.verifier, raw)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != id || got.Exp != float64(verifierNow.Unix())+9.5 {
			t.Fatalf("numeric precision: %+v", got)
		}
		if got.Enabled == nil || *got.Enabled || !slices.Equal(got.Roles, []string{"reader"}) ||
			!slices.Equal(got.Audience, []string{f.verifier.Audience}) {
			t.Fatalf("VerifyAs = %+v, %v", got, err)
		}
	}
	raw := f.sign(t, func(_ jws.Header, c map[string]any) { c["enabled"] = nil })
	if got, err := jwt.VerifyAs[appClaims](t.Context(), f.verifier, raw); err != nil || got.Enabled != nil || got.Roles != nil {
		t.Fatalf("missing and null: %+v, %v", got, err)
	}
}

var errCustom = errors.New("custom decoder called")

type rejectClaims struct{}

func (*rejectClaims) UnmarshalJSON([]byte) error { return errCustom }

func TestVerifyAsOrder(t *testing.T) {
	f := newVerifierFixture(t)
	valid := f.sign(t, nil)
	wrong := newVerifierFixture(t)
	malformed, err := jws.New(jws.Header{header.Type: "at+jwt", header.Algorithm: jwa.ES256, header.KeyID: "k1"}, []byte(`{"roles":[]} {}`), f.key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, raw string
		want      error
	}{
		{"format", "bad", jwt.ErrFormat},
		{"trailing JSON", malformed.String(), jwt.ErrFormat},
		{"signature", wrong.sign(t, nil), jwt.ErrSignature},
		{"expired", f.sign(t, func(_ jws.Header, c map[string]any) { c["exp"] = 0 }), jwt.ErrExpired},
		{"audience", f.sign(t, func(_ jws.Header, c map[string]any) { c["aud"] = "other" }), jwt.ErrClaims},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := jwt.VerifyAs[rejectClaims](t.Context(), f.verifier, tc.raw)
			if !errors.Is(err, tc.want) || !errors.Is(err, jwt.ErrInvalidToken) || errors.Is(err, errCustom) {
				t.Fatalf("VerifyAs: %v", err)
			}
		})
	}
	_, err = jwt.VerifyAs[rejectClaims](t.Context(), f.verifier, valid)
	if !errors.Is(err, errCustom) || !errors.Is(err, jwt.ErrClaims) || !errors.Is(err, jwt.ErrInvalidToken) {
		t.Fatalf("custom error: %v", err)
	}
	offline := errors.New("offline")
	f.verifier.Keys = jwt.KeySourceFunc(func(context.Context, string) ([]jwt.Key, error) { return nil, offline })
	_, err = jwt.VerifyAs[rejectClaims](t.Context(), f.verifier, valid)
	if !errors.Is(err, jwt.ErrKeysUnavailable) || !errors.Is(err, offline) || errors.Is(err, jwt.ErrInvalidToken) {
		t.Fatalf("keys: %v", err)
	}
}

func TestVerifyAsNoPartialResult(t *testing.T) {
	f := newVerifierFixture(t)
	raw := f.sign(t, func(_ jws.Header, c map[string]any) { c["id"] = 3; c["roles"] = []any{"reader", 42} })
	got, err := jwt.VerifyAs[appClaims](t.Context(), f.verifier, raw)
	var semantic *json.SemanticError
	if !errors.As(err, &semantic) || !errors.Is(err, jwt.ErrClaims) || !errors.Is(err, jwt.ErrInvalidToken) || got.ID != 0 || got.Roles != nil || got.Audience != nil {
		t.Fatalf("VerifyAs: %+v, %v", got, err)
	}
}

func FuzzAudienceList(f *testing.F) {
	for _, s := range []string{`"a"`, `["a","b"]`, `[]`, `[null]`, `[1]`, `null`, `"a" "b"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			return
		}
		got := jwt.AudienceList{"unchanged"}
		err := got.UnmarshalJSON([]byte(s))
		if err != nil {
			if !slices.Equal(got, []string{"unchanged"}) {
				t.Fatal("modified destination on failure")
			}
			return
		}
		var raw any
		if json.Unmarshal([]byte(s), &raw) != nil {
			t.Fatal("invalid JSON accepted")
		}
		switch a := raw.(type) {
		case string:
			if !slices.Equal(got, []string{a}) {
				t.Fatal("single audience changed")
			}
		case []any:
			if len(got) != len(a) {
				t.Fatal("array length changed")
			}
			for i, item := range a {
				if item != got[i] {
					t.Fatal("audience changed")
				}
			}
		default:
			t.Fatal("unexpected JSON type")
		}
	})
}

func TestAudienceList(t *testing.T) {
	for _, s := range []string{`null`, `["orders",1]`, `[null]`, `{}`} {
		list := jwt.AudienceList{"old"}
		if err := json.Unmarshal([]byte(s), &list); err == nil || !slices.Equal(list, []string{"old"}) {
			t.Fatalf("unmarshal %s: %v, %v", s, list, err)
		}
	}
	list := jwt.AudienceList{"orders", "billing"}
	claims := jwt.ClaimsSet{jwt.Audience: list}
	a, err := claims.Audiences()
	if err != nil || !slices.Equal(a, list) {
		t.Fatalf("Audiences: %v, %v", a, err)
	}
	a[0] = "other"
	if list[0] != "orders" {
		t.Fatal("Audiences shares input slice")
	}
	h := header.Parameters{header.Algorithm: jwa.Ed25519}
	if _, err := jwt.New(h, claims, exampleKey()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []jwt.AudienceList{nil, {""}} {
		if _, err := jwt.New(h, jwt.ClaimsSet{jwt.Audience: bad}, exampleKey()); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}
