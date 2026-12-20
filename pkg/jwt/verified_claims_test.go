package jwt_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
)

func TestVerifiedClaimTypes(t *testing.T) {
	f := newVerifierFixture(t)
	for _, tc := range []struct {
		name  string
		claim string
		value any
	}{
		{"numeric ID", jwt.ID, 42},
		{"null ID", jwt.ID, nil},
		{"overflow", "limit", json.Number("1e400")},
		{"nested overflow", "limits", []any{map[string]any{"amount": json.Number("-1e400")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := f.sign(t, func(_ jws.Header, c map[string]any) { c[tc.claim] = tc.value })
			token, err := f.verifier.Verify(t.Context(), raw)
			if token != nil || !errors.Is(err, jwt.ErrInvalidToken) || !errors.Is(err, jwt.ErrClaims) {
				t.Fatalf("Verify error = %v, want invalid claims", err)
			}
		})
	}
}

// Compare nested numeric claims against encoding/json's float64 decoding.
func FuzzVerifiedNumber(f *testing.F) {
	for _, s := range []string{"0", "-0.25", "1e308", "1e309", "-1e400", "9007199254740993"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 128 || s == "" {
			return
		}
		n := json.Number(s)
		if _, err := json.Marshal(n); err != nil {
			return
		}
		fx := newVerifierFixture(t)
		raw := fx.sign(t, func(_ jws.Header, c map[string]any) { c[jwt.ID] = "abc"; c["values"] = []any{n} })
		token, err := fx.verifier.Verify(t.Context(), raw)
		var want float64
		if json.Unmarshal([]byte(s), &want) != nil {
			if !errors.Is(err, jwt.ErrClaims) {
				t.Fatalf("out-of-range number: %v", err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		values, err := jwt.Get[[]any](token.Claims, "values")
		if err != nil || len(values) != 1 || values[0] != want {
			t.Fatalf("values = %v, %v, want [%v]", values, err, want)
		}
	})
}

// The verifier compares fractional dates before returning whole seconds.
func TestVerifiedFractionalDates(t *testing.T) {
	f := newVerifierFixture(t)
	seconds := verifierNow.Unix()
	raw := f.sign(t, func(_ jws.Header, c map[string]any) {
		c[jwt.Audience] = f.verifier.Audience
		c[jwt.ExpirationTime] = float64(seconds) + 0.5
		c[jwt.IssuedAt] = float64(seconds) - 0.25
		c[jwt.NotBefore] = float64(seconds) - 0.5
	})
	boundary := verifierNow.Add(500*time.Millisecond + jwt.DefaultLeeway)
	now := boundary.Add(-time.Nanosecond)
	f.verifier.Now = func() time.Time { return now }
	token, err := f.verifier.Verify(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int64{jwt.ExpirationTime: seconds, jwt.IssuedAt: seconds - 1, jwt.NotBefore: seconds - 1} {
		if got := token.Claims[name]; got != want {
			t.Errorf("%s = %#v (%T), want int64(%d)", name, got, got, want)
		}
	}
	if token.Claims[jwt.Audience] != f.verifier.Audience {
		t.Errorf("single audience changed: %v", token.Claims[jwt.Audience])
	}
	now = boundary
	if _, err := f.verifier.Verify(t.Context(), raw); !errors.Is(err, jwt.ErrExpired) {
		t.Fatalf("at expiry: %v", err)
	}
}

func TestOverflowErrorOrder(t *testing.T) {
	f := newVerifierFixture(t)
	signed := f.sign(t, func(_ jws.Header, claims map[string]any) { claims["limit"] = json.Number("1e400") })
	f.verifier.Keys = jwt.Keys{}
	if _, err := f.verifier.Verify(t.Context(), signed); !errors.Is(err, jwt.ErrSignature) {
		t.Fatalf("without matching key: %v", err)
	}
	f.verifier.Keys = jwt.KeySourceFunc(func(context.Context, string) ([]jwt.Key, error) {
		t.Fatal("key lookup before syntax checks")
		return nil, nil
	})
	parts := strings.Split(signed, ".")
	for _, input := range []string{`{"n":1e400,"n":0}`, `{"n":1e400} {}`, `{"n":1e400,`, `[1e400]`} {
		parts[1] = base64.RawURLEncoding.EncodeToString([]byte(input))
		if _, err := f.verifier.Verify(t.Context(), strings.Join(parts, ".")); !errors.Is(err, jwt.ErrFormat) {
			t.Fatalf("%s: %v", input, err)
		}
	}
}
