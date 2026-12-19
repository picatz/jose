//go:build go1.27 && !fips140v1.0

package jose_test

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/dpop"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwk/thumbprint"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
)

// The jwk and jws fields from RFC 9964 Appendix A.1, Figures 3–5.
func TestRFC9964(t *testing.T) {
	data, err := os.ReadFile("testdata/rfc9964.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		JWK jwk.Key
		JWS string
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 3 {
		t.Fatal("expected all three parameter sets")
	}
	for _, v := range vectors {
		t.Run(v.JWK[jwk.Algorithm].(string), func(t *testing.T) {
			key, err := jwk.PrivateKey(v.JWK)
			if err != nil {
				t.Fatal(err)
			}
			private := key.(*mldsa.PrivateKey)
			public := private.PublicKey()
			alg, err := jwa.ForKey(private)
			if err != nil || string(alg) != v.JWK[jwk.Algorithm] || !jwa.IsAsymmetricSignature(alg) {
				t.Fatalf("algorithm %q: %v", alg, err)
			}
			kid, err := thumbprint.FromPublicKey(public)
			if err != nil || kid != v.JWK[jwk.KeyID] {
				t.Fatalf("thumbprint %q: %v", kid, err)
			}
			sig, err := jws.Parse(v.JWS)
			if err != nil {
				t.Fatal(err)
			}
			if err := sig.Verify(public); err != nil {
				t.Fatal(err)
			}
			sig.Signature[0] ^= 1
			if err := sig.Verify(public); !errors.Is(err, jws.ErrSignature) {
				t.Fatalf("modified signature: %v", err)
			}

			value, err := jwk.PublicValue(private)
			if err != nil || jwk.IsPrivate(value) || value[jwk.Pub] != v.JWK[jwk.Pub] {
				t.Fatalf("public export: %v", err)
			}
			value[jwk.KeyID] = kid
			set := &jwk.Set{Keys: []jwk.Key{value}}
			if err := set.Validate(); err != nil {
				t.Fatal(err)
			}
			keys, err := jwt.KeysFromSet(set)
			if err != nil {
				t.Fatal(err)
			}
			h := header.Parameters{header.Algorithm: alg, header.KeyID: kid}
			token, err := jwt.New(h, jwt.ClaimsSet{jwt.Issuer: "issuer", jwt.Audience: "api", jwt.ExpirationTime: time.Now().Add(time.Hour)}, private)
			if err != nil {
				t.Fatal(err)
			}
			verifier := jwt.Verifier{Keys: keys, Issuer: "issuer", Audience: "api"}
			if _, err := verifier.Verify(t.Context(), token.String()); !errors.Is(err, jwt.ErrFormat) {
				t.Fatalf("default policy: %v", err)
			}
			verifier.Algorithms = []jwa.Algorithm{alg}
			if _, err := verifier.Verify(t.Context(), token.String()); err != nil {
				t.Fatal(err)
			}
			doc, err := jws.SignJSON([]byte("message"), jws.JSONSigner{Protected: h, Key: private})
			if err != nil {
				t.Fatal(err)
			}
			wire, err := doc.General()
			if err != nil {
				t.Fatal(err)
			}
			doc, err = jws.ParseJSON(wire)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := doc.Verify(public, alg); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMLDSABinding(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jws.New(header.Parameters{header.Algorithm: jwa.MLDSA65}, nil, key); !errors.Is(err, jws.ErrAlgorithm) {
		t.Fatalf("wrong parameters: %v", err)
	}
	value, err := jwk.PublicValue(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{jwk.Pub, jwk.Algorithm} {
		bad := maps.Clone(value)
		delete(bad, name)
		if err := jwk.Validate(bad); !errors.Is(err, jwk.ErrInvalidKey) {
			t.Errorf("missing %s: %v", name, err)
		}
	}
	for _, override := range []jwk.Key{
		{jwk.Pub: "AA"}, {jwk.Algorithm: "ML-DSA-87"}, {jwk.Algorithm: nil},
		{jwk.Priv: "AA"}, {jwk.Priv: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"}, {jwk.Priv: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
	} {
		bad := maps.Clone(value)
		maps.Copy(bad, override)
		if err := jwk.Validate(bad); !errors.Is(err, jwk.ErrInvalidKey) {
			t.Errorf("invalid AKP: %v", err)
		}
	}
}

func TestUninitializedMLDSAKeys(t *testing.T) {
	for _, key := range []any{(*mldsa.PrivateKey)(nil), (*mldsa.PublicKey)(nil), new(mldsa.PrivateKey), new(mldsa.PublicKey)} {
		if _, err := jwa.ForKey(key); err == nil {
			t.Errorf("ForKey accepted uninitialized %T", key)
		}
		if _, err := jwk.PublicValue(key); err == nil {
			t.Errorf("PublicValue accepted uninitialized %T", key)
		}
	}
}

func TestMLDSADPoP(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			key, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := dpop.NewSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			req := dpop.Request{Method: http.MethodPost, URI: "https://issuer.example/token", Thumbprint: signer.Thumbprint()}
			proof, err := signer.Proof(req.Method, req.URI, dpop.ProofOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("proof size %d bytes", len(proof))
			verifier := dpop.Verifier{MaxSize: 16 << 10}
			if _, err := verifier.Verify(t.Context(), proof, req); err == nil {
				t.Fatal("default algorithms accepted ML-DSA")
			}
			verifier.Algorithms = []jwa.Algorithm{jwa.Algorithm(params.String())}
			if _, err := verifier.Verify(t.Context(), proof, req); err != nil {
				t.Fatal(err)
			}
		})
	}
}
