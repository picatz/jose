package jwt_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk/thumbprint"
	"github.com/picatz/jose/pkg/jwt"
)

// An internal issuer pushes complete, authenticated snapshots. The watcher
// owns delivery and retries. Verification reads local state without network I/O.
func ExampleKeySourceFunc_rotation() {
	type snapshot struct {
		revision uint64
		until    time.Time
		keys     jwt.Keys
	}
	var current atomic.Pointer[snapshot]
	publish := func(revision uint64, until time.Time, keys jwt.Keys) bool {
		next := &snapshot{revision, until, slices.Clone(keys)}
		for {
			old := current.Load()
			if old != nil && revision <= old.revision {
				return false
			}
			if current.CompareAndSwap(old, next) {
				return true
			}
		}
	}
	source := jwt.KeySourceFunc(func(ctx context.Context, kid string) ([]jwt.Key, error) {
		s := current.Load()
		if s == nil || !time.Now().Before(s.until) {
			return nil, errors.New("issuer snapshot unavailable")
		}
		return s.keys.Keys(ctx, kid)
	})
	v := jwt.Verifier{Issuer: "https://issuer.example", Audience: "orders", Keys: source, Algorithms: []jwa.Algorithm{jwa.Ed25519}}
	old, raw := exampleCredential("old")
	next, replacement := exampleCredential("new")
	verify := func(token string) bool {
		_, err := v.Verify(context.Background(), token)
		return err == nil
	}
	_, err := v.Verify(context.Background(), raw)
	fmt.Println("waiting for keys:", errors.Is(err, jwt.ErrKeysUnavailable))
	until := time.Now().Add(time.Minute)
	publish(1, until, jwt.Keys{old, next})
	fmt.Println(verify(raw), verify(replacement))
	publish(2, until, jwt.Keys{next})
	fmt.Println(verify(raw), verify(replacement))
	fmt.Println("accepted late update:", publish(1, until, jwt.Keys{old, next}))
	// An authoritative empty set withdraws every key.
	publish(3, until, nil)
	fmt.Println(verify(replacement))
	// Output:
	// waiting for keys: true
	// true true
	// false true
	// accepted late update: false
	// false
}

// A trusted revocation service can veto a key even when the issuer's
// cached set still includes it. Check the actual public key, including
// candidates returned when the token omits its key ID.
func ExampleKeySourceFunc_revocation() {
	key, raw := exampleCredential("signing")
	id, err := thumbprint.FromPublicKey(key.Public)
	if err != nil {
		panic(err)
	}
	revoked := map[string]bool{id: true}
	// Any public-key source, including *jwkhttp.Keys, can supply candidates.
	source := withoutRevoked(jwt.Keys{key}, func(_ context.Context, fingerprint string) (bool, error) {
		return revoked[fingerprint], nil
	})
	v := jwt.Verifier{Issuer: "https://issuer.example", Audience: "orders", Keys: source, Algorithms: []jwa.Algorithm{jwa.Ed25519}}
	_, err = v.Verify(context.Background(), raw)
	fmt.Println(errors.Is(err, jwt.ErrSignature))
	// Output: true
}

func withoutRevoked(source jwt.KeySource, revoked func(context.Context, string) (bool, error)) jwt.KeySourceFunc {
	return func(ctx context.Context, kid string) ([]jwt.Key, error) {
		keys, err := source.Keys(ctx, kid)
		if err != nil {
			return nil, err
		}
		// This issuer uses unique IDs. Bound the extra work even without a kid.
		if len(keys) > jwt.MaxCandidateKeys {
			return nil, nil
		}
		var allowed []jwt.Key
		for _, key := range keys {
			id, err := thumbprint.FromPublicKey(key.Public)
			if err != nil {
				return nil, err
			}
			blocked, err := revoked(ctx, id)
			if err != nil {
				return nil, err
			}
			if !blocked {
				allowed = append(allowed, key)
			}
		}
		return allowed, nil
	}
}

func exampleCredential(id string) (jwt.Key, string) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519, header.KeyID: id}, jwt.ClaimsSet{
		jwt.Issuer: "https://issuer.example", jwt.Audience: "orders", jwt.ExpirationTime: time.Now().Add(time.Minute),
	}, private)
	if err != nil {
		panic(err)
	}
	return jwt.Key{ID: id, Public: public, Algorithm: jwa.Ed25519}, token.String()
}

func TestRevokedKeySource(t *testing.T) {
	key, raw := exampleCredential("original")
	alias := key
	alias.ID = "alias"
	other, _ := exampleCredential("other")
	id, err := thumbprint.FromPublicKey(key.Public)
	if err != nil {
		t.Fatal(err)
	}
	keys := jwt.Keys{key, alias, other}
	source := withoutRevoked(keys, func(_ context.Context, fp string) (bool, error) { return fp == id, nil })
	for _, kid := range []string{"original", "alias", ""} {
		got, err := source.Keys(t.Context(), kid)
		if err != nil {
			t.Fatal(err)
		}
		if kid == "" {
			if len(got) != 1 || got[0].ID != "other" {
				t.Fatalf("no kid: %v", got)
			}
		} else if len(got) != 0 {
			t.Fatalf("returned revoked key for %q", kid)
		}
	}
	offline := errors.New("revocation data unavailable")
	v := jwt.Verifier{Issuer: "https://issuer.example", Audience: "orders", Algorithms: []jwa.Algorithm{jwa.Ed25519},
		Keys: withoutRevoked(keys, func(context.Context, string) (bool, error) { return false, offline })}
	if got, err := v.Verify(t.Context(), raw); got != nil || !errors.Is(err, offline) || !errors.Is(err, jwt.ErrKeysUnavailable) || errors.Is(err, jwt.ErrInvalidToken) {
		t.Fatalf("revocation outage: %v %v", got, err)
	}
}
