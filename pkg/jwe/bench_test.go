package jwe_test

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwe"
)

// Model an encrypted session token and a larger application payload.
// Direct encryption keeps key management out of the measurements.
func BenchmarkCompact(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	h := header.Parameters{header.Algorithm: jwa.Direct, header.EncryptionAlgorithm: jwa.A256GCM, header.KeyID: "session-1"}
	d := jwe.Decrypter{Key: key, Algorithms: []jwa.Algorithm{jwa.Direct}, Encryptions: []jwa.ContentEncryption{jwa.A256GCM}}
	for _, tc := range []struct {
		name string
		size int
	}{{"1KiB", 1024}, {"64KiB", 64 << 10}} {
		payload := make([]byte, tc.size)
		rand.Read(payload)
		raw, err := jwe.Encrypt(h, payload, key)
		if err != nil {
			b.Fatal(err)
		}
		if got, _, err := d.Decrypt(raw); err != nil || !bytes.Equal(got, payload) {
			b.Fatalf("round trip failed: %v", err)
		}
		b.Run(tc.name+"/Encrypt", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := jwe.Encrypt(h, payload, key); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/Decrypt", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := d.Decrypt(raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
