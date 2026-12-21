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

type tokenRef struct {
	Issuer string `json:"iss"`
	ID     string `json:"jti"`
}

var errRevoked = errors.New("token revoked")

type revocationStore struct {
	lookup func(context.Context, tokenRef) (bool, error)
}

func (s revocationStore) Check(ctx context.Context, ref tokenRef) error {
	if ref.Issuer == "" || ref.ID == "" {
		return errors.New("missing issuer or token ID")
	}
	revoked, err := s.lookup(ctx, ref)
	if err != nil {
		return fmt.Errorf("%w: %w", jwt.ErrCheckUnavailable, err)
	}
	if revoked {
		return errRevoked
	}
	return nil
}

// Require a unique jti per issuer. In a service, replace the local map
// with a shared store and keep entries through expiration plus clock skew.
func ExampleClaimCheck_revocation() {
	const issuer = "https://issuer.example"
	key := exampleKey()
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519}, jwt.ClaimsSet{
		jwt.Issuer: issuer, jwt.ID: "credential-17", jwt.Audience: "orders", jwt.ExpirationTime: issued.Add(time.Minute),
	}, key)
	if err != nil {
		panic(err)
	}
	denied := make(map[tokenRef]bool)
	lookup := func(_ context.Context, ref tokenRef) (bool, error) { return denied[ref], nil }
	store := revocationStore{lookup: lookup}
	v := jwt.TypedVerifier[tokenRef]{
		Verifier: &jwt.Verifier{
			Issuer: issuer, Audience: "orders", Algorithms: []jwa.Algorithm{jwa.Ed25519},
			Keys: jwt.Keys{{Algorithm: jwa.Ed25519, Public: key.Public()}},
			Now:  func() time.Time { return issued },
		},
		Checks: []jwt.ClaimCheck[tokenRef]{store.Check},
	}
	ctx := context.Background()
	ref, err := v.VerifyBearer(ctx, token.String())
	if err != nil {
		panic(err)
	}
	denied[ref] = true
	_, err = v.VerifyBearer(ctx, token.String())
	fmt.Println(errors.Is(err, errRevoked), errors.Is(err, jwt.ErrInvalidToken))
	// Output: true true
}

func TestRevocationCheck(t *testing.T) {
	f := newVerifierFixture(t)
	outage := errors.New("store offline")
	raw := f.sign(t, func(_ jws.Header, c map[string]any) { c[jwt.ID] = "shared" })
	want := tokenRef{f.verifier.Issuer, "shared"}
	denied := map[tokenRef]bool{{"https://other.example", "shared"}: true}
	calls := 0
	var failure error
	lookup := func(_ context.Context, ref tokenRef) (bool, error) {
		calls++
		if ref != want {
			t.Fatalf("unexpected lookup: %v", ref)
		}
		return denied[ref], failure
	}
	store := revocationStore{lookup: lookup}
	v := jwt.TypedVerifier[tokenRef]{
		Verifier: f.verifier,
		Checks:   []jwt.ClaimCheck[tokenRef]{store.Check},
	}
	forged := newVerifierFixture(t).sign(t, func(_ jws.Header, c map[string]any) { c[jwt.ID] = "shared" })
	for _, bad := range []string{f.sign(t, nil), forged} {
		if got, err := v.VerifyBearer(t.Context(), bad); !errors.Is(err, jwt.ErrInvalidToken) || got != (tokenRef{}) || calls != 0 {
			t.Fatalf("invalid input: %v %v calls=%d", got, err, calls)
		}
	}
	if got, err := v.VerifyBearer(t.Context(), raw); err != nil || got != want || calls != 1 {
		t.Fatalf("active: %v %v", got, err)
	}
	failure = outage
	if got, err := v.VerifyBearer(t.Context(), raw); got != (tokenRef{}) || !errors.Is(err, jwt.ErrCheckUnavailable) || !errors.Is(err, outage) || errors.Is(err, jwt.ErrInvalidToken) {
		t.Fatalf("outage: %v %v", got, err)
	}
	failure = nil
	denied[want] = true
	if got, err := v.VerifyBearer(t.Context(), raw); got != (tokenRef{}) || !errors.Is(err, errRevoked) || !errors.Is(err, jwt.ErrInvalidToken) {
		t.Fatalf("revoked: %v %v", got, err)
	}
}
