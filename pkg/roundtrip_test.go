package jose_test

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/picatz/jose/pkg/dpop"
	"github.com/picatz/jose/pkg/dpop/dpophttp"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/josetest"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwe"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwk/thumbprint"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
	"github.com/picatz/jose/pkg/ni"
)

// Generate valid envelopes from arbitrary application data so these tests
// exercise the entire path from creation to authenticated consumption.
func FuzzDetachedRoundTrip(f *testing.F) {
	key := josetest.Secret(f, jwa.HS256)
	f.Add([]byte{}, false)
	f.Add([]byte{0, '.', 255}, true)
	f.Fuzz(func(t *testing.T, payload []byte, raw bool) {
		h := header.Parameters{header.Algorithm: jwa.HS256}
		if raw {
			h[header.Base64URLEncodePayload] = false
			h[header.Critical] = []string{header.Base64URLEncodePayload}
		}
		signed, err := jws.New(h, payload, key)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := signed.Detached()
		if err != nil {
			t.Fatal(err)
		}
		got, err := jws.ParseDetached(wire, payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := got.Verify(key); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Payload, payload) {
			t.Fatal("payload changed")
		}
	})
}

func FuzzEncryptedRoundTrip(f *testing.F) {
	wrapping := josetest.Secret(f, jwa.A256KW)
	direct := make([]byte, 32)
	rand.Read(direct)
	f.Add([]byte{}, false)
	f.Add([]byte{0, 255}, true)
	f.Fuzz(func(t *testing.T, plaintext []byte, wrap bool) {
		alg, key := jwa.Direct, direct
		if wrap {
			alg, key = jwa.A256KW, wrapping
		}
		h := header.Parameters{header.Algorithm: alg, header.EncryptionAlgorithm: jwa.A256GCM}
		compact, err := jwe.Encrypt(h, plaintext, key)
		if err != nil {
			t.Fatal(err)
		}
		d := jwe.Decrypter{Key: key, Algorithms: []jwa.Algorithm{alg}, Encryptions: []jwa.ContentEncryption{jwa.A256GCM}}
		got, m, err := d.Decrypt(compact)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatal("plaintext changed")
		}
		if actual, err := m.Algorithm(); err != nil || actual != alg {
			t.Fatalf("algorithm=%q err=%v", actual, err)
		}
		d.Algorithms = []jwa.Algorithm{}
		if p, m, err := d.Decrypt(compact); !errors.Is(err, jwe.ErrNotAllowed) || p != nil || m != nil {
			t.Fatalf("empty allowlist: %v", err)
		}
	})
}

func FuzzPublicKeyRoundTrip(f *testing.F) {
	f.Add("signing-1")
	f.Add("鍵🔑")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	want := josetest.KeyID(f, pub)
	f.Fuzz(func(t *testing.T, id string) {
		if !utf8.ValidString(id) {
			t.Skip()
		}
		public, err := jwk.PublicValue(key)
		if err != nil {
			t.Fatal(err)
		}
		public[jwk.KeyID] = id
		wire, err := json.Marshal(jwk.Set{Keys: []jwk.Key{public}})
		if err != nil {
			t.Fatal(err)
		}
		set, err := jwk.ParseSet(wire)
		if err != nil {
			t.Fatal(err)
		}
		if err := set.Validate(); err != nil {
			t.Fatal(err)
		}
		keys, err := jwt.KeysFromSet(set)
		if err != nil || len(keys) != 1 || keys[0].ID != id {
			t.Fatalf("key set round trip: %v", err)
		}
		if !pub.Equal(keys[0].Public) {
			t.Fatal("public key changed")
		}
		got, err := thumbprint.FromPublicKey(keys[0].Public)
		if err != nil || got != want {
			t.Fatalf("key ID affected thumbprint: %v", err)
		}
	})
}

func FuzzBearerRoundTrip(f *testing.F) {
	f.Add("alice")
	f.Add("用户")
	key := josetest.Key(f, jwa.EdDSA)
	v := jwt.Verifier{
		Keys:       jwt.Keys{{Public: key.Public(), Algorithm: jwa.EdDSA}},
		Algorithms: []jwa.Algorithm{jwa.EdDSA},
		Issuer:     "issuer",
		Audience:   "api",
	}
	f.Fuzz(func(t *testing.T, subject string) {
		// Bound the escaped JSON to fit the verifier's default token limit.
		if len(subject) > 512 || !utf8.ValidString(subject) {
			t.Skip()
		}
		token := josetest.Token(t, key, jwt.ClaimsSet{
			jwt.Issuer:         v.Issuer,
			jwt.Audience:       v.Audience,
			jwt.Subject:        subject,
			jwt.ExpirationTime: time.Now().Add(time.Hour),
		})
		req := httptest.NewRequest(http.MethodGet, "https://api.example/", nil)
		jwthttp.SetBearerToken(req, token)
		compact, err := jwthttp.BearerToken(req)
		if err != nil {
			t.Fatal(err)
		}
		got, err := v.Verify(t.Context(), compact)
		if err != nil {
			t.Fatal(err)
		}
		if got.Claims[jwt.Subject] != subject {
			t.Fatal("subject changed")
		}
	})
}

func FuzzProofRoundTrip(f *testing.F) {
	f.Add("nonce")
	f.Add("")
	signer, err := dpop.NewSigner(josetest.Key(f, jwa.ES256))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, nonce string) {
		if len(nonce) > 256 {
			t.Skip()
		}
		nonce = base64.RawURLEncoding.EncodeToString([]byte(nonce))
		const uri = "https://issuer.example/token"
		req := httptest.NewRequest(http.MethodPost, uri, nil)
		proof, err := dpophttp.ProofForRequest(signer, req, dpop.ProofOptions{Nonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(dpop.HeaderName, proof)
		wire, err := dpophttp.FromRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		expected := dpop.Request{Method: req.Method, URI: uri, Nonce: nonce, Thumbprint: signer.Thumbprint()}
		v := dpop.Verifier{Algorithms: []jwa.Algorithm{jwa.ES256}, Replay: dpop.NewMemoryReplayCache(1, nil)}
		if _, err := v.Verify(t.Context(), wire, expected); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(t.Context(), wire, expected); !errors.Is(err, dpop.ErrReplay) {
			t.Fatalf("second use: %v", err)
		}
	})
}

func FuzzNamedInformationRoundTrip(f *testing.F) {
	f.Add([]byte("Hello World!"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA3_256, crypto.SHA3_384, crypto.SHA3_512} {
			u, err := ni.Sum(h, data)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := ni.Parse(u.String())
			if err != nil || parsed.String() != u.String() || !parsed.Matches(data) {
				t.Fatalf("%v round trip: %v", h, err)
			}
		}
	})
}
