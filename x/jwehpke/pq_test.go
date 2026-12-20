package jwehpke_test

import (
	"bytes"
	"crypto/hpke"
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
