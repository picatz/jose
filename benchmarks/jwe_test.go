package benchmarks_test

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwe"
)

type cipherSuite struct {
	name    string
	encrypt func([]byte) (string, error)
	decrypt func(string) ([]byte, error)
}

func directGCM(t testing.TB) []cipherSuite {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	h := header.Parameters{header.Algorithm: jwa.Direct, header.EncryptionAlgorithm: jwa.A256GCM}
	d := jwe.Decrypter{Key: key, Algorithms: []jwa.Algorithm{jwa.Direct}, Encryptions: []jwa.ContentEncryption{jwa.A256GCM}}
	e, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return []cipherSuite{
		{"picatz", func(data []byte) (string, error) { return jwe.Encrypt(h, data, key) }, func(raw string) ([]byte, error) {
			data, _, err := d.Decrypt(raw)
			return data, err
		}},
		{"go-jose", func(data []byte) (string, error) {
			m, err := e.Encrypt(data)
			if err != nil {
				return "", err
			}
			return m.CompactSerialize()
		}, func(raw string) ([]byte, error) {
			m, err := jose.ParseEncrypted(raw, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A256GCM})
			if err != nil {
				return nil, err
			}
			return m.Decrypt(key)
		}},
	}
}

func TestJWEInterop(t *testing.T) {
	impls := directGCM(t)
	for _, payload := range [][]byte{nil, []byte("session"), bytes.Repeat([]byte{0, 255}, 2048)} {
		for _, src := range impls {
			raw, err := src.encrypt(payload)
			if err != nil {
				t.Fatal(err)
			}
			for _, dst := range impls {
				got, err := dst.decrypt(raw)
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("%s to %s (%d bytes): %v", src.name, dst.name, len(payload), err)
				}
			}
		}
	}
}

// BenchmarkJWE includes compact serialization on writes and parsing on reads.
func BenchmarkJWE(b *testing.B) {
	impls := directGCM(b)
	for _, size := range []int{256, 4096} {
		payload := bytes.Repeat([]byte("x"), size)
		raw, err := impls[0].encrypt(payload)
		if err != nil {
			b.Fatal(err)
		}
		for _, impl := range impls {
			b.Run(fmt.Sprintf("bytes=%d/lib=%s", size, impl.name), func(b *testing.B) {
				b.Run("Encrypt", func(b *testing.B) {
					for b.Loop() {
						if _, err := impl.encrypt(payload); err != nil {
							b.Fatal(err)
						}
					}
				})
				b.Run("Decrypt", func(b *testing.B) {
					for b.Loop() {
						if _, err := impl.decrypt(raw); err != nil {
							b.Fatal(err)
						}
					}
				})
			})
		}
	}
}
