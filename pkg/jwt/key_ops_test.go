package jwt_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwt"
)

func TestKeysFromSetMetadata(t *testing.T) {
	f := newVerifierFixture(t)
	key, err := jwk.PublicValue(f.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	key[jwk.KeyID] = "k1"
	raw := f.sign(t, nil)
	for _, tc := range []struct {
		name     string
		metadata jwk.Key
		want     error
	}{
		{"Go", jwk.Key{jwk.KeyOperations: []string{"sign", "verify"}}, nil},
		{"JSON", jwk.Key{jwk.KeyOperations: []any{"verify"}}, nil},
		{"sign only", jwk.Key{jwk.KeyOperations: []string{"sign"}}, jwt.ErrSignature},
		{"unknown operation", jwk.Key{jwk.KeyOperations: []string{"custom", "verify"}}, nil},
		{"duplicate", jwk.Key{jwk.KeyOperations: []string{"verify", "verify"}}, jwk.ErrFormat},
		{"mixed", jwk.Key{jwk.KeyOperations: []any{"verify", nil}}, jwk.ErrFormat},
		{"scalar", jwk.Key{jwk.KeyOperations: "verify"}, jwk.ErrFormat},
		{"null", jwk.Key{jwk.KeyOperations: nil}, jwk.ErrFormat},
		{"numeric kid", jwk.Key{jwk.KeyID: 1}, jwk.ErrFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := &jwk.Set{Keys: []jwk.Key{clone(key, tc.metadata)}}
			data, err := json.Marshal(set)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := jwk.ParseSet(data)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range []*jwk.Set{set, parsed} {
				keys, err := jwt.KeysFromSet(s)
				if err == nil {
					v := *f.verifier
					v.Keys = keys
					_, err = v.Verify(t.Context(), raw)
				}
				if !errors.Is(err, tc.want) {
					t.Errorf("metadata %#v: got %v, want %v", s.Keys[0], err, tc.want)
				}
			}
		})
	}
}
