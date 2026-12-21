//go:build interop

package jose_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
)

// Each peer verifies a Go JWS and returns a new JWS over the same claims.
// Only public SPKI keys and compact tokens cross the process boundary.
func TestAccessTokenPeers(t *testing.T) {
	t.Run("Java", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		exchange(t, key, jwa.RS256, "java", "testdata/peers/Peer.java")
	})
	t.Run("Node", func(t *testing.T) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		exchange(t, key, jwa.Ed25519, "node", "testdata/peers/peer.mjs")
	})
	t.Run("Python", func(t *testing.T) {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		exchange(t, key, jwa.MLDSA65, "python3", "testdata/peers/peer.py")
	})
}

func exchange(t *testing.T, key crypto.Signer, alg jwa.Algorithm, runtime, script string) {
	t.Helper()
	const payload = `{"iss":"issuer","aud":["orders","billing"],"sub":"alice","client_id":"shop","iat":1800000000,"exp":1800000300,"jti":"123","scope":"orders:read"}`
	signed, err := jws.New(jws.Header{header.Type: "at+jwt", header.Algorithm: alg}, []byte(payload), key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	run := func(compact string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, runtime, script)
		cmd.Stdin = strings.NewReader(base64.StdEncoding.EncodeToString(der) + "\n" + compact + "\n")
		return cmd.Output()
	}

	compact := signed.String()
	out, err := run(compact)
	if err != nil {
		if e, ok := errors.AsType[*exec.ExitError](err); ok {
			t.Log(string(e.Stderr))
		}
		t.Fatal(err)
	}
	spki, raw, ok := strings.Cut(strings.ReplaceAll(strings.TrimSpace(string(out)), "\r\n", "\n"), "\n")
	if !ok || strings.ContainsAny(raw, "\r\n") {
		t.Fatal("expected a fresh peer key and compact token")
	}
	data, err := base64.StdEncoding.DecodeString(spki)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(data, der) {
		t.Fatal("peer returned the original key")
	}
	pub, err := x509.ParsePKIXPublicKey(data)
	if err != nil {
		t.Fatal(err)
	}
	v := jwt.Verifier{
		Issuer:             "issuer",
		Audience:           "orders",
		RequireAccessToken: true,
		Algorithms:         []jwa.Algorithm{alg},
		Keys:               jwt.Keys{{Public: pub}},
		Now:                func() time.Time { return time.Unix(1800000030, 0) },
	}
	got, err := v.Verify(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Header[header.Type] != "application/at+jwt" {
		t.Fatal("expected full access token media type")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[1] != base64.RawURLEncoding.EncodeToString([]byte(payload)) {
		t.Fatal("peer changed the signed claims")
	}
	if got.Claims[jwt.Subject] != "alice" || got.Claims[jwt.Scope] != "orders:read" {
		t.Fatal("unexpected claims")
	}
	v.Keys = jwt.Keys{{Public: key.Public()}}
	if _, err := v.Verify(t.Context(), raw); !errors.Is(err, jwt.ErrSignature) {
		t.Fatalf("original key: got %v, want ErrSignature", err)
	}

	// Only an explicit signature rejection counts. A broken runtime,
	// timeout or peer that signs without verifying must fail this test.
	sig := bytes.Clone(signed.Signature)
	sig[len(sig)-1] ^= 1
	bad := compact[:strings.LastIndexByte(compact, '.')+1] + base64.RawURLEncoding.EncodeToString(sig)
	out, err = run(bad)
	if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != 3 || len(out) != 0 {
		t.Fatalf("expected signature rejection (exit 3, no output), got %v and %d bytes", err, len(out))
	}
}
