package hardware_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/eclipse-keypont/crypto11"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

// Use a configured object ID and pin the expected signing key independently.
// Keep the PKCS#11 context open while the signer is in use.
func issue(token *crypto11.Context, id []byte, expected *ecdsa.PublicKey, subject string) (string, error) {
	if len(id) == 0 || expected == nil || expected.Curve != elliptic.P256() || subject == "" {
		return "", errors.New("missing key ID, P-256 public key or subject")
	}
	keys, err := token.FindKeyPairs(id, nil)
	if err != nil {
		return "", err
	}
	if len(keys) != 1 || !expected.Equal(keys[0].Public()) {
		return "", errors.New("unexpected signing key")
	}
	signed, err := jwt.New(header.Parameters{header.Algorithm: jwa.ES256}, jwt.ClaimsSet{
		jwt.Issuer: "https://issuer.example", jwt.Audience: "orders", jwt.Subject: subject,
		jwt.ExpirationTime: time.Now().Add(time.Minute),
	}, keys[0])
	if err != nil {
		return "", err
	}
	return signed.String(), nil
}

func TestSoftHSM(t *testing.T) {
	module := os.Getenv("JOSE_SOFTHSM2_MODULE")
	if module == "" {
		t.Skip("set JOSE_SOFTHSM2_MODULE to the SoftHSM library path")
	}
	dir := t.TempDir()
	config := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(config, []byte("directories.tokendir = "+dir+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOFTHSM2_CONF", config)
	// The PINs are only for this disposable software token.
	cmd := exec.CommandContext(t.Context(), "softhsm2-util", "--module", module, "--init-token", "--free", "--label", "jose-test", "--so-pin", "12345678", "--pin", "123456")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("initialize test token: %v: %s", err, output)
	}
	token, err := crypto11.Configure(&crypto11.Config{Path: module, TokenLabel: "jose-test", Pin: "123456"})
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	id := []byte("orders")
	key, err := token.GenerateECDSAKeyPair(id, elliptic.P256())
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := key.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("expected an ECDSA public key")
	}
	raw, err := issue(token, id, pub, "alice")
	if err != nil {
		t.Fatal(err)
	}
	v := jwt.Verifier{Issuer: "https://issuer.example", Audience: "orders", Algorithms: []jwa.Algorithm{jwa.ES256}, Keys: jwt.Keys{{Public: pub, Algorithm: jwa.ES256}}}
	got, err := v.Verify(t.Context(), raw)
	if err != nil || got.Claims[jwt.Subject] != "alice" {
		t.Fatalf("verify hardware signature: %v", err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := issue(token, id, &other.PublicKey, "alice"); err == nil || raw != "" {
		t.Fatal("accepted wrong public key")
	}
	if raw, err := issue(token, []byte("missing"), pub, "alice"); err == nil || raw != "" {
		t.Fatal("accepted missing key")
	}
}
