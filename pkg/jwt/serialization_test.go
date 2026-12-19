package jwt_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
)

type sequence int

func (s *sequence) MarshalJSON() ([]byte, error) {
	(*s)++
	return fmt.Appendf(nil, "%d", *s), nil
}

func TestNewUsesSignedBytes(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var h, c sequence
	token, err := jwt.New(header.Parameters{header.Algorithm: jwa.Ed25519, "version": &h}, jwt.ClaimsSet{"revision": &c}, priv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := jws.Parse(token.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify(pub); err != nil {
		t.Errorf("verify serialized JWT: %v", err)
	}
	if h != 1 || c != 1 {
		t.Errorf("marshaled header %d times and claim %d times, want once each", h, c)
	}
}

func TestNewRejectsUnencodedJWT(t *testing.T) {
	_, err := jwt.New(header.Parameters{header.Algorithm: jwa.HS256, header.Base64URLEncodePayload: false, header.Critical: []string{"b64"}}, jwt.ClaimsSet{jwt.Subject: "alice"}, make([]byte, 32))
	if !errors.Is(err, jwt.ErrFormat) {
		t.Fatalf("unencoded JWT: got %v, want ErrFormat", err)
	}
}
