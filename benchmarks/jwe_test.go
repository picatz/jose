package benchmarks_test

import (
	"bytes"
	"crypto/rand"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwe"
)

func TestJWEInterop(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	h := header.Parameters{header.Algorithm: jwa.Direct, header.EncryptionAlgorithm: jwa.A256GCM}
	d := jwe.Decrypter{Key: key, Algorithms: []jwa.Algorithm{jwa.Direct}, Encryptions: []jwa.ContentEncryption{jwa.A256GCM}}
	e, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{nil, []byte("session"), bytes.Repeat([]byte{0, 255}, 2048)} {
		raw, err := jwe.Encrypt(h, payload, key)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := jose.ParseEncrypted(raw, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A256GCM})
		if err != nil {
			t.Fatal(err)
		}
		got, err := msg.Decrypt(key)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("go-jose decrypt (%d bytes): %v", len(payload), err)
		}
		msg, err = e.Encrypt(payload)
		if err != nil {
			t.Fatal(err)
		}
		raw, err = msg.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		got, _, err = d.Decrypt(raw)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("picatz decrypt (%d bytes): %v", len(payload), err)
		}
	}
}
