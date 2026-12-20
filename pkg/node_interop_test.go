//go:build !fips140v1.0

package jose_test

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/dpop"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwk/thumbprint"
	"github.com/picatz/jose/pkg/jwt"
)

// Node signs both messages and hashes the canonical public JWK independently.
// The trusted issuer key is separate from the key in the proof header.
func TestNodeInterop(t *testing.T) {
	data, err := os.ReadFile("testdata/node/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Algorithm  jwa.Algorithm `json:"alg"`
		Key        jwk.Key       `json:"jwk"`
		Thumbprint string        `json:"thumbprint"`
		Token      string        `json:"jwt"`
		Proof      string        `json:"proof"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	want := []jwa.Algorithm{jwa.Ed25519, jwa.MLDSA44, jwa.MLDSA65, jwa.MLDSA87}
	if len(vectors) != len(want) {
		t.Fatal("incomplete Node fixture set")
	}
	now := func() time.Time { return time.Unix(1800000000, 0) }
	for i, v := range vectors {
		alg := want[i]
		t.Run(string(alg), func(t *testing.T) {
			if v.Algorithm != alg || jwk.IsPrivate(v.Key) {
				t.Fatal("unexpected fixture key")
			}
			key, err := jwk.PublicKey(v.Key)
			if err != nil {
				t.Fatal(err)
			}
			verifier := jwt.Verifier{
				Keys: jwt.Keys{{Algorithm: alg, Public: key}}, Algorithms: []jwa.Algorithm{alg},
				Issuer: "https://issuer.example", Audience: "orders", Now: now,
			}
			verifier.MaxSize = len(v.Token) - 1
			if got, err := verifier.Verify(t.Context(), v.Token); got != nil || !errors.Is(err, jwt.ErrFormat) {
				t.Fatalf("oversized JWT: %v", err)
			}
			verifier.MaxSize++
			token, err := verifier.Verify(t.Context(), v.Token)
			if err != nil {
				t.Fatal(err)
			}
			bound, err := dpop.BoundThumbprint(token.Claims)
			if err != nil || bound != v.Thumbprint {
				t.Fatalf("token binding %q: %v", bound, err)
			}
			proofs := dpop.Verifier{
				Algorithms: []jwa.Algorithm{alg}, Now: now, Replay: dpop.NewMemoryReplayCache(1, now),
				// Larger ML-DSA proofs include the public key as well as the signature.
				MaxSize: len(v.Proof) - 1,
			}
			req := dpop.Request{
				URI: "https://api.example/orders?limit=10", Method: http.MethodGet,
				Thumbprint: bound, Nonce: "example-nonce", AccessToken: v.Token,
			}
			// Size rejection must leave the replay entry available.
			if got, err := proofs.Verify(t.Context(), v.Proof, req); got != nil || !errors.Is(err, dpop.ErrInvalidProof) {
				t.Fatalf("oversized proof: %v", err)
			}
			proofs.MaxSize++
			proof, err := proofs.Verify(t.Context(), v.Proof, req)
			if err != nil {
				t.Fatal(err)
			}
			urn, err := thumbprint.URN(proof.PublicKey)
			if err != nil || urn != thumbprint.URNPrefix+v.Thumbprint {
				t.Fatalf("thumbprint URI %q: %v", urn, err)
			}
			if _, err := proofs.Verify(t.Context(), v.Proof, req); !errors.Is(err, dpop.ErrReplay) {
				t.Fatalf("second verification: %v", err)
			}
		})
	}
}
