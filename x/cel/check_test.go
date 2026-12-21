package josecel_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"cel.dev/cel-go/cel"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/x/cel"
)

func ExampleCompile() {
	type claims struct {
		Tenant string `json:"tenant"`
		Scope  string `json:"scope"`
	}
	check, err := josecel.Compile(`claims.tenant == "acme" && jose.hasScope(claims.scope, "orders:read")`,
		func(c claims) map[string]any { return map[string]any{"tenant": c.Tenant, "scope": c.Scope} })
	if err != nil {
		panic(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519}, jwt.ClaimsSet{
		jwt.Issuer: "https://issuer.example", jwt.Audience: "orders", jwt.ExpirationTime: time.Now().Add(time.Minute),
		"tenant": "acme", "scope": "orders:read orders:write",
	}, key)
	if err != nil {
		panic(err)
	}
	v := jwt.TypedVerifier[claims]{
		Verifier: &jwt.Verifier{Issuer: "https://issuer.example", Audience: "orders", Algorithms: []jwa.Algorithm{jwa.Ed25519}, Keys: jwt.Keys{{Public: pub}}},
		Checks:   []jwt.ClaimCheck[claims]{check},
	}
	c, err := v.VerifyBearer(context.Background(), token.String())
	if err != nil {
		panic(err)
	}
	fmt.Println(c.Tenant)
	// Output: acme
}

func ExampleLibrary() {
	env, err := cel.NewEnv(josecel.Library())
	if err != nil {
		panic(err)
	}
	ast, issues := env.Compile(`jose.isAsymmetricSignature("ML-DSA-65") && jose.isKeyManagement("RSA-OAEP-256") && jose.isContentEncryption("A256GCM")`)
	if issues.Err() != nil {
		panic(issues.Err())
	}
	program, err := env.Program(ast)
	if err != nil {
		panic(err)
	}
	result, _, err := program.Eval(map[string]any{})
	if err != nil {
		panic(err)
	}
	fmt.Println(result)
	// Output: true
}

func project(v any) map[string]any { return map[string]any{"value": v} }

func TestPolicy(t *testing.T) {
	for _, expr := range []string{"claims.value", "1", "unknown()", strings.Repeat(" ", 4097) + "true"} {
		if _, err := josecel.Compile(expr, project); err == nil {
			t.Errorf("accepted %.25s", expr)
		}
	}
	for _, tc := range []struct {
		expr  string
		value any
		want  error
	}{
		{`jose.hasAudience(claims.value, "a")`, "a", nil},
		{`jose.hasAudience(claims.value, "a")`, []string{"z", "a"}, nil},
		{`jose.hasAudience(claims.value, "a")`, []any{"a", 42}, josecel.ErrEvaluation},
		{`jose.hasAudience(claims.value, "a")`, "A", josecel.ErrDenied},
		{`jose.hasScope(claims.value, "read")`, "read:all", josecel.ErrDenied},
		{`jose.hasScope(claims.value, "read")`, "write read", nil},
		{`jose.hasScope(claims.value, "read")`, "read  write", josecel.ErrEvaluation},
		{`jose.hasScope(claims.value, "read")`, "read\twrite", josecel.ErrEvaluation},
		{`jose.hasScope(claims.value, "read")`, false, josecel.ErrEvaluation},
		{`claims.missing == "x"`, "sensitive", josecel.ErrEvaluation},
		{`claims.value == 9007199254740993`, int64(9007199254740993), nil},
		{`claims.value.all(x, x == 0)`, make([]int, 12000), josecel.ErrEvaluation},
	} {
		check, err := josecel.Compile(tc.expr, project)
		if err != nil {
			t.Fatal(err)
		}
		if err := check(t.Context(), tc.value); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.expr, err, tc.want)
		}
	}
}

func TestConcurrent(t *testing.T) {
	check, err := josecel.Compile(`claims.value == "orders"`, project)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := check(ctx, "orders"); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if err := check(t.Context(), "orders"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

func BenchmarkCheck(b *testing.B) {
	check, err := josecel.Compile(`jose.hasScope(claims.value, "read")`, project)
	if err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if err := check(ctx, "write read"); err != nil {
			b.Fatal(err)
		}
	}
}

func TestVerifiedOnly(t *testing.T) {
	type claims struct {
		Tenant string `json:"tenant"`
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	check, err := josecel.Compile(`claims.tenant == "acme"`, func(c claims) map[string]any {
		count++
		return map[string]any{"tenant": c.Tenant}
	})
	if err != nil {
		t.Fatal(err)
	}
	v := jwt.TypedVerifier[claims]{
		Verifier: &jwt.Verifier{Issuer: "issuer", Audience: "orders", Algorithms: []jwa.Algorithm{jwa.Ed25519}, Keys: jwt.Keys{{Public: pub}}},
		Checks:   []jwt.ClaimCheck[claims]{check},
	}
	for _, issuer := range []string{"other", "issuer"} {
		token, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519}, jwt.ClaimsSet{jwt.Issuer: issuer, jwt.Audience: "orders", jwt.ExpirationTime: time.Now().Add(time.Minute), "tenant": "wrong"}, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := v.VerifyBearer(t.Context(), token.String())
		if c.Tenant != "" || !errors.Is(err, jwt.ErrInvalidToken) || errors.Is(err, josecel.ErrDenied) != (issuer == "issuer") {
			t.Fatalf("verify %q: %v", issuer, err)
		}
	}
	if count != 1 {
		t.Fatalf("projected %d tokens", count)
	}
}
