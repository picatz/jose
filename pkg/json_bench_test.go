package jose_test

import (
	"testing"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwe"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
)

// Use symmetric keys to keep public-key operations out of the JSON timings.
func BenchmarkJSON(b *testing.B) {
	key := make([]byte, 32)
	h := header.Parameters{header.Algorithm: jwa.HS256, header.KeyID: "one"}
	claims := jwt.ClaimsSet{
		jwt.Issuer:         "issuer",
		jwt.Subject:        "alice",
		jwt.Audience:       []string{"api", "web"},
		jwt.ExpirationTime: time.Now().Add(time.Hour),
		"roles":            []string{"reader", "writer"},
	}
	token, err := jwt.New(h, claims, key)
	if err != nil {
		b.Fatal(err)
	}
	raw := token.String()
	v := jwt.Verifier{
		Issuer:     "issuer",
		Audience:   "api",
		Algorithms: []jwa.Algorithm{jwa.HS256},
		Keys:       jwt.Keys{{ID: "one", Algorithm: jwa.HS256, Public: key}},
	}
	payload := make([]byte, 1024)
	signed, err := jws.SignJSON(payload, jws.JSONSigner{Protected: h, Key: key})
	if err != nil {
		b.Fatal(err)
	}
	signature, err := signed.General()
	if err != nil {
		b.Fatal(err)
	}
	protected := header.Parameters{header.EncryptionAlgorithm: jwa.A256GCM, header.Algorithm: jwa.Direct}
	encrypted, err := jwe.EncryptJSON(protected, nil, payload, nil, jwe.RecipientKey{Key: key})
	if err != nil {
		b.Fatal(err)
	}
	ciphertext, err := encrypted.Flattened()
	if err != nil {
		b.Fatal(err)
	}
	set := []byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"one","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","key_ops":["verify"]}]}`)
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"NewJWT", func() error { _, err := jwt.New(h, claims, key); return err }},
		{"VerifyJWT", func() error { _, err := v.Verify(b.Context(), raw); return err }},
		{"ParseJWS", func() error { _, err := jws.ParseJSON(signature); return err }},
		{"ParseJWE", func() error { _, err := jwe.ParseJSON(ciphertext); return err }},
		{"ParseJWKS", func() error { _, err := jwk.ParseSet(set); return err }},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := tc.run(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
