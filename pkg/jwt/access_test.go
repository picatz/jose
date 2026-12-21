package jwt_test

import (
	"errors"
	"testing"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
)

func TestRequireAccessToken(t *testing.T) {
	f := newVerifierFixture(t)
	v := *f.verifier
	v.RequireAccessToken, v.Types = true, nil
	type app struct {
		Subject string `json:"sub"`
	}
	typed := jwt.TypedVerifier[app]{Verifier: &v}
	issue := func(change func(jws.Header, map[string]any)) string {
		return f.sign(t, func(h jws.Header, c map[string]any) {
			c[jwt.ID], c[jwt.ClientID] = "id", "orders"
			change(h, c)
		})
	}
	for _, typ := range []string{"at+jwt", "application/at+jwt", "AT+JWT"} {
		raw := issue(func(h jws.Header, c map[string]any) { h[header.Type] = typ; c[jwt.Scope] = "read orders:write" })
		if got, err := typed.VerifyBearer(t.Context(), raw); err != nil || got.Subject != "alice" {
			t.Fatalf("%s: %v, %v", typ, got, err)
		}
	}
	reject := func(raw string, want error) {
		t.Helper()
		got, err := typed.VerifyBearer(t.Context(), raw)
		if got != (app{}) || !errors.Is(err, want) || !errors.Is(err, jwt.ErrInvalidToken) {
			t.Fatalf("got %v, %v, want %v", got, err, want)
		}
	}
	for _, name := range []string{jwt.Subject, jwt.ID, jwt.ClientID, jwt.IssuedAt, jwt.Issuer, jwt.Audience, jwt.ExpirationTime} {
		t.Run(name, func(t *testing.T) {
			reject(issue(func(_ jws.Header, c map[string]any) { delete(c, name) }), jwt.ErrClaims)
			for _, bad := range []any{nil, "", false} {
				reject(issue(func(_ jws.Header, c map[string]any) { c[name] = bad }), jwt.ErrClaims)
			}
		})
	}
	for _, scope := range []any{nil, []string{"read"}, "", " read", "read ", "read  write", "read\twrite", "a\"b", "\\", "π"} {
		reject(issue(func(_ jws.Header, c map[string]any) { c[jwt.Scope] = scope }), jwt.ErrClaims)
	}
	reject(issue(func(h jws.Header, _ map[string]any) { delete(h, header.Type) }), jwt.ErrFormat)
	reject(issue(func(h jws.Header, _ map[string]any) { h[header.Type] = "JWT" }), jwt.ErrFormat)
	raw := f.sign(t, nil)
	if _, err := f.verifier.Verify(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
	reject(raw, jwt.ErrClaims)
	for _, configure := range []func(*jwt.Verifier){
		func(v *jwt.Verifier) { v.AnyAudience = true },
		func(v *jwt.Verifier) { v.AnyIssuer = true },
		func(v *jwt.Verifier) { v.AllowNoExpiry = true },
		func(v *jwt.Verifier) { v.Types = []string{"JWT"} },
	} {
		config := v
		configure(&config)
		if _, err := config.Verify(t.Context(), raw); err == nil || errors.Is(err, jwt.ErrInvalidToken) {
			t.Fatalf("configuration error = %v", err)
		}
	}
}
