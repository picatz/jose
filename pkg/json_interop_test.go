package jose_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwe"
	"github.com/picatz/jose/pkg/jwt"
)

// Construct an HS256 JWT with only the original encoding/json and crypto/hmac.
// Include values whose JSON v2 defaults would change the signed bytes.
func TestJWTJSONInterop(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	h := header.Parameters{header.Algorithm: jwa.HS256, header.Type: jwt.Type}
	claims := jwt.ClaimsSet{
		jwt.Issuer:         "issuer",
		jwt.Subject:        "A < B & C",
		jwt.Audience:       []string{"api", "web"},
		jwt.ExpirationTime: time.Now().Add(time.Hour).Unix(),
		"data":             [3]byte{1, 2, 3},
		"empty":            []string(nil),
		"duration":         time.Second,
		"nested":           json.RawMessage(`{"n": 42, "s":"<>"}`),
	}
	encode := func(v any) string {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	input := encode(h) + "." + encode(claims)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(input))
	raw := input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	verifier := jwt.Verifier{
		Issuer:     "issuer",
		Audience:   "api",
		Algorithms: []jwa.Algorithm{jwa.HS256},
		Keys:       jwt.Keys{{Algorithm: jwa.HS256, Public: key}},
	}
	verified, err := verifier.Verify(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Claims[jwt.Subject] != claims[jwt.Subject] {
		t.Fatal("subject changed")
	}
	token, err := jwt.New(h, claims, key)
	if err != nil {
		t.Fatal(err)
	}
	if token.String() != raw {
		t.Fatal("signed bytes differ from encoding/json and crypto/hmac")
	}
}

// An empty but present external AAD adds a period to the authenticated
// input (RFC 7516 §5.1). It must survive serialization as an empty string.
func TestJWEJSONInterop(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	plaintext := []byte("message")
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, gcm.NonceSize())
	rand.Read(iv)
	encode := base64.RawURLEncoding.EncodeToString
	protected := encode([]byte(`{ "enc":"A256GCM", "alg":"dir" }`))
	sealed := gcm.Seal(nil, iv, plaintext, []byte(protected+"."))
	n := len(sealed) - gcm.Overhead()
	wire, err := json.Marshal(map[string]string{
		"protected": protected, "aad": "", "iv": encode(iv),
		"ciphertext": encode(sealed[:n]), "tag": encode(sealed[n:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwe.ParseJSON(wire)
	if err != nil {
		t.Fatal(err)
	}
	flat, err := parsed.Flattened()
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal(flat, &fields); err != nil {
		t.Fatal(err)
	}
	if aad, ok := fields["aad"]; !ok || aad != "" || fields["protected"] != protected {
		t.Fatal("authenticated input changed")
	}
	parsed, err = jwe.ParseJSON(flat)
	if err != nil {
		t.Fatal(err)
	}
	d := jwe.Decrypter{
		Key:         key,
		Algorithms:  []jwa.Algorithm{jwa.Direct},
		Encryptions: []jwa.ContentEncryption{jwa.A256GCM},
	}
	got, _, err := d.DecryptJSON(parsed)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("DecryptJSON: %q, %v", got, err)
	}
}
