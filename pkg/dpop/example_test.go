package dpop_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/picatz/jose/pkg/dpop"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

// A client mints a proof for a token request; the authorization server
// verifies it and binds the issued token to the proof key's thumbprint.
// The key can be any crypto.Signer, including one held in hardware.
func Example() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	signer, err := dpop.NewSigner(key)
	if err != nil {
		panic(err)
	}
	proof, err := signer.Proof(http.MethodPost, "https://as.example.com/token", dpop.ProofOptions{})
	if err != nil {
		panic(err)
	}

	verifier := dpop.Verifier{Replay: dpop.NewMemoryReplayCache(10_000, nil)}
	verified, err := verifier.Verify(context.Background(), proof, dpop.Request{
		Method: http.MethodPost,
		URI:    "https://as.example.com/token",
	})
	if err != nil {
		panic(err)
	}

	// Put this in the access token's "cnf" claim: jwt.ConfirmationFor(key).
	fmt.Println(verified.Thumbprint == signer.Thumbprint())
	// Output: true
}

// The resource server accepts a private JWT access token profile with a
// dedicated issuer key and audience. It checks the access token before
// using its confirmation claim to verify the proof.
func ExampleVerifier_resourceServer() {
	const issuer, api = "https://as.example", "https://api.example"
	const uri = api + "/photos"
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	signer, err := dpop.NewSigner(holder)
	if err != nil {
		panic(err)
	}

	// Simulate issuance after the authorization server verifies a token
	// request proof. In production use the thumbprint from that verified proof.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	access, err := jwt.New(header.Parameters{header.Algorithm: jwa.ES256}, jwt.ClaimsSet{
		jwt.Issuer: issuer, jwt.Audience: api, jwt.ExpirationTime: time.Now().Add(5 * time.Minute),
		jwt.Confirmation: map[string]any{"jkt": signer.Thumbprint()},
	}, key)
	if err != nil {
		panic(err)
	}

	// The client includes the nonce challenged by the resource server.
	nonce := rand.Text()
	raw := access.String()
	proof, err := signer.Proof(http.MethodGet, uri, dpop.ProofOptions{AccessToken: raw, Nonce: nonce})
	if err != nil {
		panic(err)
	}

	// Configure once per server. A fleet needs a shared atomic replay store.
	tokens := jwt.Verifier{
		Keys:   jwt.Keys{{Public: key.Public(), Algorithm: jwa.ES256}},
		Issuer: issuer, Audience: api,
		Algorithms: []jwa.Algorithm{jwa.ES256}, Types: []string{"JWT"},
	}
	store := dpop.NewMemoryReplayCache(10_000, nil)
	replay := dpop.ReplayCacheFunc(func(ctx context.Context, jti string, expires time.Time) (bool, error) {
		// Namespace entries when independent APIs share a store.
		return store.Seen(ctx, api+"\x00"+jti, expires)
	})
	proofs := dpop.Verifier{Algorithms: []jwa.Algorithm{jwa.ES256}, Replay: replay}

	ctx := context.Background()
	token, err := tokens.Verify(ctx, raw)
	if err != nil {
		panic(err)
	}
	bound, err := dpop.BoundThumbprint(token.Claims)
	if err != nil {
		panic(err)
	}
	// Use the actual request method, configured external URI and server nonce.
	req := dpop.Request{Method: http.MethodGet, URI: uri, Thumbprint: bound, AccessToken: raw, Nonce: nonce}
	if _, err := proofs.Verify(ctx, proof, req); err != nil {
		panic(err)
	}
	// Check authorization for the resource separately.
	_, err = proofs.Verify(ctx, proof, req)
	fmt.Println(errors.Is(err, dpop.ErrReplay))
	// Output: true
}
