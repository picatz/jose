package jwt_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
)

func ExampleTypedVerifier() {
	type Claims struct {
		Subject string `json:"sub"`
		Tenant  string `json:"tenant"`
	}
	key := exampleKey()
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519}, jwt.ClaimsSet{
		jwt.Issuer: "https://issuer.example", jwt.Audience: "orders",
		jwt.ExpirationTime: issued.Add(time.Minute), jwt.Subject: "alice", "tenant": "acme",
	}, key)
	if err != nil {
		panic(err)
	}

	requireSubject := func(_ context.Context, c Claims) error {
		if c.Subject == "" {
			return errors.New("missing subject")
		}
		return nil
	}
	tenant := func(want string) jwt.ClaimCheck[Claims] {
		return func(_ context.Context, c Claims) error {
			if c.Tenant == "" || c.Tenant != want {
				return errors.New("wrong tenant")
			}
			return nil
		}
	}
	v := jwt.TypedVerifier[Claims]{
		Verifier: &jwt.Verifier{
			Issuer: "https://issuer.example", Audience: "orders",
			Keys:       jwt.Keys{{Algorithm: jwa.Ed25519, Public: key.Public()}},
			Algorithms: []jwa.Algorithm{jwa.Ed25519},
			Now:        func() time.Time { return issued },
		},
		Checks: []jwt.ClaimCheck[Claims]{requireSubject, tenant("acme")},
	}
	c, err := v.Verify(context.Background(), token.String())
	if err != nil {
		panic(err)
	}
	fmt.Println(c.Subject)
	// Output: alice
}

func TestTypedVerifier(t *testing.T) {
	type claims struct {
		ID uint64 `json:"id"`
	}
	f := newVerifierFixture(t)
	sign := func(id any) string {
		return f.sign(t, func(_ jws.Header, c map[string]any) { c["id"] = id })
	}
	valid := sign(42)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rejected := errors.New("rejected")
	var order string
	v := jwt.TypedVerifier[claims]{Verifier: f.verifier, Checks: []jwt.ClaimCheck[claims]{
		func(seen context.Context, c claims) error {
			if seen != ctx {
				t.Fatal("lost context")
			}
			order += "a"
			if c.ID != 42 {
				return rejected
			}
			return nil
		},
		func(context.Context, claims) error { order += "b"; return nil },
	}}
	if got, err := v.Verify(ctx, valid); err != nil || got.ID != 42 || order != "ab" {
		t.Fatalf("valid: %+v %v %q", got, err, order)
	}
	for _, tc := range []struct {
		name, raw, order string
		want             error
	}{
		{"rejected", sign(7), "a", rejected},
		{"decode", sign("wrong"), "", jwt.ErrClaims},
		{"invalid", "malformed", "", jwt.ErrFormat},
		{"signature", newVerifierFixture(t).sign(t, nil), "", jwt.ErrSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			order = ""
			got, err := v.Verify(ctx, tc.raw)
			if got != (claims{}) || !errors.Is(err, tc.want) || !errors.Is(err, jwt.ErrInvalidToken) || order != tc.order {
				t.Fatalf("Verify: %+v %v %q", got, err, order)
			}
			if tc.want == rejected && !errors.Is(err, jwt.ErrClaims) {
				t.Fatal(err)
			}
		})
	}
	order = ""
	v.Checks = append(v.Checks, nil)
	if _, err := v.Verify(ctx, valid); err == nil || errors.Is(err, jwt.ErrInvalidToken) || order != "" {
		t.Fatalf("nil check: %v %q", err, order)
	}
	v.Checks = nil
	if got, err := v.Verify(ctx, valid); err != nil || got.ID != 42 {
		t.Fatalf("no checks: %+v %v", got, err)
	}
	v.Checks = []jwt.ClaimCheck[claims]{
		func(context.Context, claims) error { cancel(); order += "c"; return rejected },
		func(context.Context, claims) error { order += "d"; return nil },
	}
	for range 2 {
		if got, err := v.Verify(ctx, valid); got != (claims{}) || !errors.Is(err, context.Canceled) || order != "c" {
			t.Fatalf("cancellation: %+v %v %q", got, err, order)
		}
	}
}

func TestVerifyBearerBeforeDecode(t *testing.T) {
	f := newVerifierFixture(t)
	v := jwt.TypedVerifier[rejectClaims]{Verifier: f.verifier}
	for _, cnf := range []any{nil, "invalid", map[string]any{"jkt": "holder"}} {
		raw := f.sign(t, func(_ jws.Header, c map[string]any) { c[jwt.Confirmation] = cnf })
		if _, err := v.VerifyBearer(t.Context(), raw); !errors.Is(err, jwt.ErrClaims) || !errors.Is(err, jwt.ErrInvalidToken) || errors.Is(err, errCustom) {
			t.Fatalf("VerifyBearer with cnf %v: %v", cnf, err)
		}
		if _, err := v.Verify(t.Context(), raw); !errors.Is(err, errCustom) {
			t.Fatalf("Verify with cnf %v: %v", cnf, err)
		}
	}
}

func ExampleClaimCheck() {
	type claims struct {
		Session string `json:"sid"`
	}
	// A session lookup distinguishes a revoked session from a store outage.
	active := func(lookup func(context.Context, string) (bool, error)) jwt.ClaimCheck[claims] {
		return func(ctx context.Context, c claims) error {
			if c.Session == "" {
				return errors.New("missing session")
			}
			ok, err := lookup(ctx, c.Session)
			if err != nil {
				return fmt.Errorf("%w: %w", jwt.ErrCheckUnavailable, err)
			}
			if !ok {
				return errors.New("session revoked")
			}
			return nil
		}
	}
	check := active(func(context.Context, string) (bool, error) {
		return false, errors.New("service offline")
	})
	err := check(context.Background(), claims{Session: "123"})
	fmt.Println(errors.Is(err, jwt.ErrCheckUnavailable))
	// Output: true
}

func TestClaimCheckUnavailable(t *testing.T) {
	f := newVerifierFixture(t)
	offline := errors.New("offline")
	v := jwt.TypedVerifier[*appClaims]{Verifier: f.verifier, Checks: []jwt.ClaimCheck[*appClaims]{
		func(context.Context, *appClaims) error { return fmt.Errorf("%w: %w", jwt.ErrCheckUnavailable, offline) },
		func(context.Context, *appClaims) error { t.Fatal("ran after failure"); return nil },
	}}
	got, err := v.Verify(t.Context(), f.sign(t, nil))
	if got != nil || !errors.Is(err, offline) || !errors.Is(err, jwt.ErrCheckUnavailable) || errors.Is(err, jwt.ErrInvalidToken) || errors.Is(err, jwt.ErrClaims) {
		t.Fatalf("got %v, %v", got, err)
	}
}
