package jwehpke_test

import (
	"bytes"
	"crypto/hpke"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/x/jwehpke"
)

var pqSuites = []struct {
	alg jwa.Algorithm
	kem hpke.KEM
}{
	{"HPKE-8", hpke.MLKEM768P256()},
	{"HPKE-9", hpke.MLKEM768X25519()},
	{"HPKE-10", hpke.MLKEM1024P384()},
	{"HPKE-12", hpke.MLKEM768()},
	{"HPKE-13", hpke.MLKEM1024()},
}

func pqSuite(alg jwa.Algorithm, wrap bool) jwehpke.Suite {
	s := jwehpke.Suite{Algorithm: alg, KeyID: "recipient"}
	if wrap {
		s.Algorithm += "-KE"
		s.Encryption = jwa.A256GCM
	}
	return s
}

func BenchmarkPostQuantum(b *testing.B) {
	for _, tc := range pqSuites {
		for _, wrap := range []bool{false, true} {
			s := pqSuite(tc.alg, wrap)
			b.Run(string(s.Algorithm), func(b *testing.B) {
				key, err := tc.kem.GenerateKey()
				if err != nil {
					b.Fatal(err)
				}
				public := key.PublicKey()
				for _, size := range []int{256, 16 << 10} {
					plaintext := bytes.Repeat([]byte("x"), size)
					wire, err := s.Encrypt(public, plaintext)
					if err != nil {
						b.Fatal(err)
					}
					b.Run(fmt.Sprintf("bytes=%d", size), func(b *testing.B) {
						b.Run("Encrypt", func(b *testing.B) {
							b.ReportAllocs()
							for b.Loop() {
								if _, err := s.Encrypt(public, plaintext); err != nil {
									b.Fatal(err)
								}
							}
						})
						b.Run("Decrypt", func(b *testing.B) {
							b.ReportAllocs()
							for b.Loop() {
								if _, err := s.Decrypt(key, wire); err != nil {
									b.Fatal(err)
								}
							}
						})
					})
				}
			})
		}
	}
}

func FuzzPostQuantumCompact(f *testing.F) {
	for i := range pqSuites {
		f.Add(uint8(i), false, []byte{}, uint8(1))
		f.Add(uint8(i), true, []byte("session"), uint8(4))
	}
	f.Fuzz(func(t *testing.T, index uint8, wrap bool, payload []byte, segment uint8) {
		if len(payload) > 32<<10 {
			return
		}
		tc := pqSuites[int(index)%len(pqSuites)]
		key, err := tc.kem.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		s := pqSuite(tc.alg, wrap)
		raw, err := s.Encrypt(key.PublicKey(), payload)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Decrypt(key, raw)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("round trip: %v", err)
		}
		parts := strings.Split(raw, ".")
		if len(parts) != 5 {
			t.Fatalf("got %d segments", len(parts))
		}
		i := int(segment) % len(parts)
		parts[i] += "AA"
		if got, err := s.Decrypt(key, strings.Join(parts, ".")); got != nil || !errors.Is(err, jwehpke.ErrDecrypt) {
			t.Fatalf("modified segment %d: %v", i, err)
		}
	})
}

func TestHybridContentSegments(t *testing.T) {
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s := pqSuite("HPKE-9", true)
	for _, n := range []int{0, 1, 2, 3, 15, 16, 17, 16 << 10} {
		payload := bytes.Repeat([]byte{0xff}, n)
		wire, err := s.Encrypt(key.PublicKey(), payload)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Decrypt(key, wire)
		if err != nil || !bytes.Equal(got, payload) || cap(got) != len(got) {
			t.Fatalf("decrypt %d bytes: len %d cap %d err %v", n, len(got), cap(got), err)
		}
		parts := strings.Split(wire, ".")
		for _, i := range []int{2, 3, 4} {
			original := parts[i]
			if original == "" {
				continue
			}
			changed := "A"
			if original[0] == 'A' {
				changed = "B"
			}
			for _, invalid := range []string{original[1:], changed + original[1:], "\n" + original, original + "="} {
				parts[i] = invalid
				if out, err := s.Decrypt(key, strings.Join(parts, ".")); out != nil || !errors.Is(err, jwehpke.ErrDecrypt) {
					t.Fatalf("size %d segment %d: %v", n, i, err)
				}
			}
			parts[i] = original
		}
	}
}

// Without external AAD, compact and flattened JWE carry the same authenticated
// segments. Translate the wire fields without re-encoding the protected header.
func TestPostQuantumSerializations(t *testing.T) {
	for _, tc := range pqSuites {
		for _, wrap := range []bool{false, true} {
			s := pqSuite(tc.alg, wrap)
			t.Run(string(s.Algorithm), func(t *testing.T) {
				key, err := tc.kem.GenerateKey()
				if err != nil {
					t.Fatal(err)
				}
				for _, payload := range [][]byte{nil, {0, 255}, bytes.Repeat([]byte("data"), 1024)} {
					raw, err := s.Encrypt(key.PublicKey(), payload)
					if err != nil {
						t.Fatal(err)
					}
					parts := strings.Split(raw, ".")
					if len(parts) != 5 {
						t.Fatalf("got %d compact segments", len(parts))
					}
					fields := map[string]string{"protected": parts[0], "encrypted_key": parts[1], "ciphertext": parts[3]}
					if wrap {
						fields["iv"], fields["tag"] = parts[2], parts[4]
					}
					wire, err := json.Marshal(fields)
					if err != nil {
						t.Fatal(err)
					}
					if got, err := s.DecryptJSON(key, wire, nil); err != nil || !bytes.Equal(got, payload) {
						t.Fatalf("compact to JSON: %v", err)
					}

					for _, aad := range [][]byte{nil, {}, []byte("orders")} {
						wire, err := s.EncryptJSON(key.PublicKey(), payload, aad)
						if err != nil {
							t.Fatal(err)
						}
						var obj map[string]string
						if err := json.Unmarshal(wire, &obj); err != nil {
							t.Fatal(err)
						}
						compact := strings.Join([]string{obj["protected"], obj["encrypted_key"], obj["iv"], obj["ciphertext"], obj["tag"]}, ".")
						got, err := s.Decrypt(key, compact)
						if aad != nil {
							// Compact JWE cannot carry external AAD, even an explicit empty value.
							if got != nil || !errors.Is(err, jwehpke.ErrDecrypt) {
								t.Fatalf("dropped AAD: %v", err)
							}
						} else if err != nil || !bytes.Equal(got, payload) {
							t.Fatalf("JSON to compact: %v", err)
						}
					}
				}
			})
		}
	}
}
