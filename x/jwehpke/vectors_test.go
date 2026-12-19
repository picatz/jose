//go:build go1.26

package jwehpke

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/picatz/jose/internal/base64url"
	"github.com/picatz/jose/pkg/jwa"
)

// Appendix A, draft-ietf-jose-hpke-encrypt-22. The plaintext digest
// fixes the exact bytes expected from both serializations.
func TestClassicalVectors(t *testing.T) {
	testVectors(t, "classical", 11, "40f8c64c1eaaabec674c37469b1137cd1d1d4e8999b72ee6d03e77fabfcd99b4")
}

func testVectors(t *testing.T, name string, count int, digest string) {
	data, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Alg       jwa.Algorithm
		JWK       map[string]string
		Compact   string
		Flattened json.RawMessage
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != count {
		t.Fatalf("got %d vectors, want %d", len(vectors), count)
	}
	for _, v := range vectors {
		t.Run(string(v.Alg), func(t *testing.T) {
			s := Suite{Algorithm: v.Alg, KeyID: v.JWK["kid"]}
			if strings.HasSuffix(string(v.Alg), "-KE") {
				s.Encryption = jwa.A256GCM
				if v.Alg == "HPKE-0-KE" || v.Alg == "HPKE-3-KE" {
					s.Encryption = jwa.A128GCM
				}
			}
			p, err := s.params()
			if err != nil {
				t.Fatal(err)
			}
			field := "d"
			if v.JWK["kty"] == "AKP" {
				field = "priv"
			}
			secret, err := base64url.Decode(v.JWK[field])
			if err != nil {
				t.Fatal(err)
			}
			key, err := p.kem.NewPrivateKey(secret)
			if err != nil {
				t.Fatal(err)
			}
			if pub, ok := v.JWK["pub"]; ok && pub != base64url.Encode(key.PublicKey().Bytes()) {
				t.Fatal("public key mismatch")
			}
			plain, err := s.Decrypt(key, v.Compact)
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprintf("%x", sha256.Sum256(plain)); got != digest {
				t.Fatalf("compact digest %s", got)
			}
			aad := []byte("The Fellowship of the Ring")
			other, err := s.DecryptJSON(key, v.Flattened, aad)
			if err != nil || !bytes.Equal(plain, other) {
				t.Fatalf("flattened digest %x, err %v", sha256.Sum256(other), err)
			}
			compact, err := s.Encrypt(key.PublicKey(), plain)
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.Decrypt(key, compact)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("round trip: %v", err)
			}
			wire, err := s.EncryptJSON(key.PublicKey(), plain, aad)
			if err != nil {
				t.Fatal(err)
			}
			got, err = s.DecryptJSON(key, wire, aad)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("JSON round trip: %v", err)
			}
		})
	}
}

// Appendix A, draft-ietf-jose-hpke-pq-pqt-02. The plaintext uses en
// dashes where the classical vectors use ASCII hyphens.
func TestPostQuantumVectors(t *testing.T) {
	testVectors(t, "pq", 10, "f5c3e318a8c09ba078afdf853fcbb871e91844fa444ee8764bacf5dece5bc8b4")
}
