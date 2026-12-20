package jwt_test

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
)

// The fixed and general key source paths must make the same decisions.
func TestFixedKeySelection(t *testing.T) {
	f := newVerifierFixture(t)
	raw := f.sign(t, nil)
	withoutID := f.sign(t, func(h jws.Header, _ map[string]any) { delete(h, header.KeyID) })
	key := f.key.Public()
	skipped := make(jwt.Keys, jwt.MaxCandidateKeys+1)
	for i := range skipped {
		skipped[i] = jwt.Key{ID: "other", Public: key}
	}
	for _, tc := range []struct {
		name, token string
		keys        jwt.Keys
		accept      bool
	}{
		{"empty", raw, nil, false},
		{"wrong ID", raw, skipped, false},
		{"no ID", withoutID, skipped, true},
		{"wildcard", raw, jwt.Keys{{Public: key}}, true},
		{"algorithm", raw, jwt.Keys{{ID: "k1", Public: key, Algorithm: jwa.ES384}}, false},
		{"late match", raw, append(skipped, jwt.Key{ID: "k1", Public: key}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, source := range []jwt.KeySource{tc.keys, jwt.KeySourceFunc(tc.keys.Keys)} {
				v := *f.verifier
				v.Keys = source
				got, err := v.Verify(t.Context(), tc.token)
				if tc.accept && (got == nil || err != nil) || !tc.accept && (got != nil || !errors.Is(err, jwt.ErrSignature)) {
					t.Fatalf("%T: token present=%t, error=%v", source, got != nil, err)
				}
			}
		})
	}
}

func BenchmarkFixedKeys(b *testing.B) {
	key := exampleKey()
	pub := key.Public()
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519}, jwt.ClaimsSet{
		jwt.Issuer: "issuer", jwt.Audience: "api", jwt.ExpirationTime: time.Now().Add(time.Hour),
	}, key)
	if err != nil {
		b.Fatal(err)
	}
	raw := token.String()
	for _, n := range []int{1, 8, 64} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			keys := make(jwt.Keys, n)
			for i := range keys {
				keys[i] = jwt.Key{ID: strconv.Itoa(i), Algorithm: jwa.Ed25519, Public: pub}
			}
			v := jwt.Verifier{Issuer: "issuer", Audience: "api", Algorithms: []jwa.Algorithm{jwa.Ed25519}, Keys: keys}
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				if _, err := v.Verify(ctx, raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
