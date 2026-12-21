package benchmarks_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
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

// Check both recipient slots and the peer's serialized envelope.
func TestJWEGeneralInterop(t *testing.T) {
	keys := [][]byte{make([]byte, 16), make([]byte, 32)}
	for _, k := range keys {
		rand.Read(k)
	}
	algs := []jwa.Algorithm{jwa.A128KW, jwa.A256KW}
	peerAlgs := []jose.KeyAlgorithm{jose.A128KW, jose.A256KW}
	peer, err := jose.NewMultiEncrypter(jose.A256GCM, []jose.Recipient{
		{Algorithm: peerAlgs[0], Key: keys[0], KeyID: "alice"},
		{Algorithm: peerAlgs[1], Key: keys[1], KeyID: "bob"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, aad := range [][]byte{nil, []byte("tenant/42")} {
		for _, payload := range [][]byte{[]byte("orders"), bytes.Repeat([]byte{0, 255}, 2048)} {
			own, err := jwe.EncryptJSON(header.Parameters{header.EncryptionAlgorithm: jwa.A256GCM}, nil, payload, aad,
				jwe.RecipientKey{Header: header.Parameters{header.Algorithm: algs[0], header.KeyID: "alice"}, Key: keys[0]},
				jwe.RecipientKey{Header: header.Parameters{header.Algorithm: algs[1], header.KeyID: "bob"}, Key: keys[1]})
			if err != nil {
				t.Fatal(err)
			}
			wire, err := own.General()
			if err != nil {
				t.Fatal(err)
			}
			other, err := jose.ParseEncryptedJSON(string(wire), peerAlgs, []jose.ContentEncryption{jose.A256GCM})
			if err != nil {
				t.Fatal(err)
			}
			encrypted, err := peer.EncryptWithAuthData(payload, aad)
			if err != nil {
				t.Fatal(err)
			}
			// go-jose v4.1.9 also writes the first encrypted_key at the top
			// level. Keep refusing mixed general and flattened syntax.
			reply := []byte(encrypted.FullSerialize())
			var envelope map[string]any
			if err := json.Unmarshal(reply, &envelope); err != nil {
				t.Fatal(err)
			}
			received, err := jwe.ParseJSON(reply)
			if _, mixed := envelope["encrypted_key"]; mixed {
				if !errors.Is(err, jwe.ErrMalformed) {
					t.Fatalf("mixed syntax: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			for i, key := range keys {
				if received != nil {
					d := jwe.Decrypter{Key: key, Algorithms: []jwa.Algorithm{algs[i]}, Encryptions: []jwa.ContentEncryption{jwa.A256GCM}}
					got, index, err := d.DecryptJSONWithAAD(received, aad)
					if err != nil || index != i || !bytes.Equal(got, payload) {
						t.Fatalf("go-jose to picatz recipient %d: index %d, %v", i, index, err)
					}
				}
				index, _, got, err := other.DecryptMulti(key)
				if err != nil || index != i || !bytes.Equal(got, payload) || !bytes.Equal(other.GetAuthData(), aad) {
					t.Fatalf("picatz to go-jose recipient %d: index %d, %v", i, index, err)
				}
			}
		}
	}
}

func TestJWEFlattenedInterop(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	peer, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.A256KW, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := jwe.Decrypter{Key: key, Algorithms: []jwa.Algorithm{jwa.A256KW}, Encryptions: []jwa.ContentEncryption{jwa.A256GCM}}
	payload := []byte("order")
	for _, aad := range [][]byte{nil, []byte("tenant/42")} {
		encrypted, err := peer.EncryptWithAuthData(payload, aad)
		if err != nil {
			t.Fatal(err)
		}
		received, err := jwe.ParseJSON([]byte(encrypted.FullSerialize()))
		if err != nil {
			t.Fatal(err)
		}
		got, index, err := d.DecryptJSONWithAAD(received, aad)
		if err != nil || index != 0 || !bytes.Equal(got, payload) {
			t.Fatalf("go-jose to picatz: index %d, %v", index, err)
		}
		if got, index, err = d.DecryptJSONWithAAD(received, []byte("tenant/43")); !errors.Is(err, jwe.ErrDecryption) || got != nil || index != -1 {
			t.Fatal("unexpected result for different tenant")
		}
		own, err := jwe.EncryptJSON(header.Parameters{header.EncryptionAlgorithm: jwa.A256GCM, header.Algorithm: jwa.A256KW}, nil, payload, aad, jwe.RecipientKey{Key: key})
		if err != nil {
			t.Fatal(err)
		}
		wire, err := own.Flattened()
		if err != nil {
			t.Fatal(err)
		}
		other, err := jose.ParseEncryptedJSON(string(wire), []jose.KeyAlgorithm{jose.A256KW}, []jose.ContentEncryption{jose.A256GCM})
		if err != nil {
			t.Fatal(err)
		}
		got, err = other.Decrypt(key)
		if err != nil || !bytes.Equal(got, payload) || !bytes.Equal(other.GetAuthData(), aad) {
			t.Fatalf("picatz to go-jose: %v", err)
		}
	}
}
