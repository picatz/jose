package jwt_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
)

func TestGet(t *testing.T) {
	c := jwt.ClaimsSet{"empty": "", "custom": false, "null": nil, "items": []any{"sensitive"}}
	if b, err := jwt.Get[bool](c, "custom"); err != nil || b {
		t.Errorf("false = %v, %v", b, err)
	}
	if s, err := jwt.Get[string](c, "empty"); err != nil || s != "" {
		t.Errorf("empty = %q, %v", s, err)
	}
	if _, err := jwt.Get[string](nil, "absent"); !errors.Is(err, jwt.ErrClaimNotFound) {
		t.Errorf("missing = %v", err)
	}
	for _, name := range []string{"null", "items", "custom"} {
		if _, err := jwt.Get[string](c, name); !errors.Is(err, jwt.ErrClaims) || strings.Contains(err.Error(), "sensitive") {
			t.Errorf("%s = %v", name, err)
		}
	}
}

func TestAudiences(t *testing.T) {
	if _, err := (jwt.ClaimsSet(nil)).Audiences(); !errors.Is(err, jwt.ErrClaimNotFound) {
		t.Fatal(err)
	}
	for _, v := range []any{nil, 42, []any{"api", nil}, []string(nil), []any(nil), map[string]any{}} {
		if got, err := (jwt.ClaimsSet{jwt.Audience: v}).Audiences(); got != nil || !errors.Is(err, jwt.ErrClaims) {
			t.Errorf("%#v = %v, %v", v, got, err)
		}
	}
	for _, tc := range []struct {
		value any
		want  []string
	}{
		{"api", []string{"api"}}, {[]string{"a", "b", "a"}, []string{"a", "b", "a"}}, {[]any{"a", "b"}, []string{"a", "b"}}, {[]string{}, []string{}},
	} {
		c := jwt.ClaimsSet{jwt.Audience: tc.value}
		got, err := c.Audiences()
		if err != nil || got == nil || !slices.Equal(got, tc.want) {
			t.Fatalf("%#v = %v, %v", tc.value, got, err)
		}
		if len(got) > 0 {
			got[0] = "changed"
		}
		again, err := c.Audiences()
		if err != nil || !slices.Equal(again, tc.want) {
			t.Fatal("result aliases claims")
		}
	}
}

func ExampleGet() {
	// After verifying the token, apply the application's subject policy.
	claims := jwt.ClaimsSet{jwt.Subject: "alice"}
	sub, err := jwt.Get[string](claims, jwt.Subject)
	if err != nil || sub == "" {
		return
	}
	fmt.Println(sub)
	// Output: alice
}

func ExampleClaimsSet_Audiences() {
	for _, value := range []any{"client", []string{"client", "other"}} {
		claims := jwt.ClaimsSet{jwt.Audience: value}
		aud, err := claims.Audiences()
		if err != nil {
			panic(err)
		}
		fmt.Println(aud)
	}
	// Output:
	// [client]
	// [client other]
}

func TestVerifiedAudiences(t *testing.T) {
	f := newVerifierFixture(t)
	for _, value := range []any{f.verifier.Audience, []string{f.verifier.Audience, "other"}} {
		raw := f.sign(t, func(_ jws.Header, c map[string]any) { c[jwt.Audience] = value })
		token, err := f.verifier.Verify(t.Context(), raw)
		if err != nil {
			t.Fatal(err)
		}
		aud, err := token.Claims.Audiences()
		if err != nil || len(aud) == 0 || aud[0] != f.verifier.Audience {
			t.Fatalf("Audiences = %v, %v", aud, err)
		}
		if sub, err := jwt.Get[string](token.Claims, jwt.Subject); err != nil || sub != "alice" {
			t.Fatalf("subject = %q, %v", sub, err)
		}
	}
}
