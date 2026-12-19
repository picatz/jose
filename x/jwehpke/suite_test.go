//go:build go1.26

package jwehpke_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/picatz/jose/internal/base64url"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/x/jwehpke"
)

func ExampleSuite() {
	key, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		panic(err)
	}
	suite := jwehpke.Suite{Algorithm: "HPKE-3", KeyID: "recipient-1"}
	compact, err := suite.Encrypt(key.PublicKey(), []byte("hello"))
	if err != nil {
		panic(err)
	}
	plaintext, err := suite.Decrypt(key, compact)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))
	// Output: hello
}

func TestSuitePolicy(t *testing.T) {
	key, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []jwehpke.Suite{
		{}, {Algorithm: "HPKE-3"}, {Algorithm: "HPKE-0", Encryption: jwa.A128GCM},
		{Algorithm: "HPKE-0-KE"}, {Algorithm: "HPKE-0-KE", Encryption: jwa.A128CBCHS256},
		{Algorithm: "HPKE-4-KE", Encryption: jwa.A256GCM}, {Algorithm: "HPKE-6-KE", Encryption: jwa.A256GCM},
	} {
		if _, err := s.Encrypt(key.PublicKey(), nil); !errors.Is(err, jwehpke.ErrSuite) {
			t.Errorf("%+v: %v", s, err)
		}
	}
	s := jwehpke.Suite{Algorithm: "HPKE-0", KeyID: "key"}
	msg, err := s.Encrypt(key.PublicKey(), []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []jwehpke.Suite{{Algorithm: "HPKE-7"}, {Algorithm: "HPKE-0", KeyID: "other"}} {
		if _, err := other.Decrypt(key, msg); !errors.Is(err, jwehpke.ErrDecrypt) {
			t.Errorf("mismatch: %v", err)
		}
	}
}

func TestAuthenticatedSegments(t *testing.T) {
	for _, s := range []jwehpke.Suite{{Algorithm: "HPKE-0"}, {Algorithm: "HPKE-0-KE", Encryption: jwa.A192GCM}} {
		t.Run(string(s.Algorithm), func(t *testing.T) {
			kem := hpke.DHKEM(ecdh.P256())
			key, err := kem.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			wrong, err := kem.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			msg, err := s.Encrypt(key.PublicKey(), []byte("data"))
			if err != nil {
				t.Fatal(err)
			}
			if p, err := s.Decrypt(wrong, msg); p != nil || !errors.Is(err, jwehpke.ErrDecrypt) {
				t.Errorf("wrong key: %v", err)
			}
			parts := strings.Split(msg, ".")
			for i, part := range parts {
				changed := strings.Split(msg, ".")
				changed[i] = "AA"
				if part != "" {
					b, err := base64url.Decode(part)
					if err != nil {
						t.Fatal(err)
					}
					b[len(b)-1] ^= 1
					changed[i] = base64url.Encode(b)
				}
				if p, err := s.Decrypt(key, strings.Join(changed, ".")); p != nil || !errors.Is(err, jwehpke.ErrDecrypt) {
					t.Errorf("segment %d: %v", i, err)
				}
			}
			for _, aad := range [][]byte{nil, {}, []byte("context")} {
				wire, err := s.EncryptJSON(key.PublicKey(), nil, aad)
				if err != nil {
					t.Fatal(err)
				}
				if p, err := s.DecryptJSON(key, wire, aad); err != nil || len(p) != 0 {
					t.Fatalf("empty payload: %v", err)
				}
				bad := []byte{}
				if aad != nil {
					bad = nil
				}
				if _, err := s.DecryptJSON(key, wire, bad); !errors.Is(err, jwehpke.ErrDecrypt) {
					t.Errorf("aad mismatch: %v", err)
				}
				for _, prefix := range []string{`{"protected":"",`, `{"Protected":"",`, `{"unprotected":{},`, `{"tag":null,`} {
					malformed := append([]byte(prefix), wire[1:]...)
					if _, err := s.DecryptJSON(key, malformed, aad); !errors.Is(err, jwehpke.ErrDecrypt) {
						t.Errorf("accepted %s", prefix)
					}
				}
				if len(aad) > 0 {
					modified := bytes.Replace(wire, []byte(base64url.Encode(aad)), []byte("YWJj"), 1)
					if _, err := s.DecryptJSON(key, modified, []byte("abc")); !errors.Is(err, jwehpke.ErrDecrypt) {
						t.Errorf("modified aad: %v", err)
					}
				}
			}
		})
	}
}

// Use the standard library directly so an inconsistent JOSE header still
// has a valid authentication tag. Header policy must independently reject it.
func TestIntegratedHeaderPolicy(t *testing.T) {
	key, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s := jwehpke.Suite{Algorithm: "HPKE-3"}
	for _, header := range []string{
		`{"alg":"HPKE-3"}`,
		`{"alg":"HPKE-3","enc":"A128GCM"}`,
		`{"alg":"HPKE-3","ek":""}`,
		`{"alg":"HPKE-3","alg":"HPKE-3"}`,
		`{"alg":"HPKE-3","psk_id":"a"}`,
		`{"alg":"HPKE-3","crit":["new"]}`,
		`{"alg":"HPKE-3","zip":"DEF"}`,
		`{"ALG":"HPKE-3"}`,
	} {
		enc, sender, err := hpke.NewSender(key.PublicKey(), hpke.HKDFSHA256(), hpke.AES128GCM(), nil)
		if err != nil {
			t.Fatal(err)
		}
		protected := base64url.Encode([]byte(header))
		ct, err := sender.Seal([]byte(protected), []byte("hello"))
		if err != nil {
			t.Fatal(err)
		}
		msg := protected + "." + base64url.Encode(enc) + ".." + base64url.Encode(ct) + "."
		plain, err := s.Decrypt(key, msg)
		if header == `{"alg":"HPKE-3"}` {
			if err != nil || string(plain) != "hello" {
				t.Fatal(err)
			}
		} else if plain != nil || !errors.Is(err, jwehpke.ErrDecrypt) {
			t.Errorf("%s: %v", header, err)
		}
	}
}

func ExampleSuite_EncryptJSON() {
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		panic(err)
	}
	suite := jwehpke.Suite{Algorithm: "HPKE-9-KE", Encryption: jwa.A256GCM}
	// The context is public. The recipient supplies its own expected value.
	aad := []byte("application/example")
	wire, err := suite.EncryptJSON(key.PublicKey(), []byte("hello"), aad)
	if err != nil {
		panic(err)
	}
	plaintext, err := suite.DecryptJSON(key, wire, aad)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))
	// Output: hello
}

func TestHybridKeyBinding(t *testing.T) {
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s := jwehpke.Suite{Algorithm: "HPKE-9"}
	msg, err := s.Encrypt(key.PublicKey(), []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []jwa.Algorithm{"HPKE-3", "HPKE-8", "HPKE-12", "HPKE-11"} {
		other := jwehpke.Suite{Algorithm: alg}
		if _, err := other.Encrypt(key.PublicKey(), nil); !errors.Is(err, jwehpke.ErrSuite) {
			t.Errorf("Encrypt %s: %v", alg, err)
		}
		if p, err := other.Decrypt(key, msg); p != nil || !errors.Is(err, jwehpke.ErrSuite) {
			t.Errorf("Decrypt %s: %v", alg, err)
		}
	}
}

// Exercise both HPKE modes with binary payloads and external context.
func FuzzJSONRoundTrip(f *testing.F) {
	f.Add([]byte{}, []byte{}, false)
	f.Add([]byte{0, 255}, []byte("context"), true)
	direct, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	hybrid, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, plaintext, aad []byte, wrap bool) {
		s := jwehpke.Suite{Algorithm: "HPKE-3"}
		key := direct
		if wrap {
			s = jwehpke.Suite{Algorithm: "HPKE-9-KE", Encryption: jwa.A256GCM}
			key = hybrid
		}
		wire, err := s.EncryptJSON(key.PublicKey(), plaintext, aad)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.DecryptJSON(key, wire, aad)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("JSON round trip: %v", err)
		}
		other := append([]byte{1}, aad...)
		if p, err := s.DecryptJSON(key, wire, other); !errors.Is(err, jwehpke.ErrDecrypt) || p != nil {
			t.Fatalf("wrong context: %v", err)
		}
	})
}
