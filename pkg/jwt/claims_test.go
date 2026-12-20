package jwt_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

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
		{"api", []string{"api"}},
		{[]string{"a", "b", "a"}, []string{"a", "b", "a"}},
		{[]any{"a", "b"}, []string{"a", "b"}},
		{[]string{}, []string{}},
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

func ExampleGet_optional() {
	// Only an absent claim should select the application's default.
	for _, claims := range []jwt.ClaimsSet{{}, {"limit": float64(0)}, {"limit": nil}} {
		limit, err := jwt.Get[float64](claims, "limit")
		switch {
		case errors.Is(err, jwt.ErrClaimNotFound):
			limit = 10
		case err != nil:
			fmt.Println("invalid limit")
			continue
		}
		fmt.Println(limit)
	}
	// Output:
	// 10
	// 0
	// invalid limit
}

func TestClaimErrors(t *testing.T) {
	for _, tc := range []struct {
		name        string
		claims      jwt.ClaimsSet
		want, other error
	}{
		{"absent", nil, jwt.ErrClaimNotFound, jwt.ErrClaims},
		{"null", jwt.ClaimsSet{jwt.Audience: nil}, jwt.ErrClaims, jwt.ErrClaimNotFound},
		{"wrong type", jwt.ClaimsSet{jwt.Audience: 42}, jwt.ErrClaims, jwt.ErrClaimNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, getErr := jwt.Get[string](tc.claims, jwt.Audience)
			_, audErr := tc.claims.Audiences()
			for _, err := range []error{getErr, audErr} {
				wrapped := fmt.Errorf("reading audience: %w", err)
				if !errors.Is(wrapped, tc.want) || errors.Is(wrapped, tc.other) || errors.Is(wrapped, jwt.ErrInvalidToken) {
					t.Errorf("unexpected claim error: %v", err)
				}
			}
			f := newVerifierFixture(t)
			raw := f.sign(t, func(_ jws.Header, c map[string]any) {
				delete(c, jwt.Audience)
				if v, ok := tc.claims[jwt.Audience]; ok {
					c[jwt.Audience] = v
				}
			})
			_, err := f.verifier.Verify(t.Context(), raw)
			if !errors.Is(err, jwt.ErrInvalidToken) || !errors.Is(err, jwt.ErrClaims) {
				t.Errorf("Verify = %v", err)
			}
		})
	}
}

// Audiences should give the same result for an application-created
// ClaimsSet and the string or []any produced by encoding/json.
func FuzzAudienceRoundTrip(f *testing.F) {
	f.Add("api", "other", true)
	f.Add("api", "", false)
	f.Add("service", "service", true)
	f.Fuzz(func(t *testing.T, first, second string, array bool) {
		if !utf8.ValidString(first) || !utf8.ValidString(second) {
			t.Skip()
		}
		claims := jwt.ClaimsSet{jwt.Audience: first}
		want := []string{first}
		if array {
			want = append(want, second)
			claims[jwt.Audience] = slices.Clone(want)
		}
		wire, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		var decoded jwt.ClaimsSet
		if err := json.Unmarshal(wire, &decoded); err != nil {
			t.Fatal(err)
		}
		for _, c := range []jwt.ClaimsSet{claims, decoded} {
			got, err := c.Audiences()
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("Audiences = %q, %v, want %q", got, err, want)
			}
		}
	})
}

func TestParseClaimObjects(t *testing.T) {
	for _, tc := range []struct{ header, claims string }{
		{`null`, `{}`},
		{`{}`, `null`},
		{`{}`, `{"aud":null}`},
		{`{}`, `{"aud":["a",1]}`},
	} {
		raw := rawToken(t, tc.header, tc.claims, nil)
		if _, err := jwt.Parse(raw); !errors.Is(err, jwt.ErrFormat) || !errors.Is(err, jwt.ErrInvalidToken) {
			t.Errorf("Parse(%s, %s): %v", tc.header, tc.claims, err)
		}
	}
}

func TestParseNumericDates(t *testing.T) {
	for _, name := range []string{jwt.IssuedAt, jwt.NotBefore, jwt.ExpirationTime} {
		for _, tc := range []struct {
			value any
			want  int64
			valid bool
		}{
			{0, 0, true},
			{1.75, 1, true},
			{253402300799.0, 253402300799, true},
			{253402300800.0, 0, false},
			{-0.5, 0, false},
			{nil, 0, false},
			{"1", 0, false},
		} {
			token, err := jwt.Parse(rawToken(t, `{"alg":"none"}`, jwt.ClaimsSet{name: tc.value}, nil))
			if !tc.valid {
				if !errors.Is(err, jwt.ErrFormat) {
					t.Errorf("%s=%v: got %v, want ErrFormat", name, tc.value, err)
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := token.Claims[name]; got != tc.want {
				t.Errorf("%s=%v: got %T(%v), want int64(%d)", name, tc.value, got, got, tc.want)
			}
		}
	}
}
