package dpophttp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/picatz/jose/pkg/dpop"
	"github.com/picatz/jose/pkg/dpop/dpophttp"
)

// A client presents a bound access token. The server looks up the expected
// key from the token issuer and checks each proof only once.
func ExampleTransport() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	signer, err := dpop.NewSigner(key)
	if err != nil {
		panic(err)
	}

	// Simulate an issuer's record for a valid opaque token. For a JWT,
	// verify the access token first and use dpop.BoundThumbprint on its claims.
	bindings := map[string]string{"access-token": signer.Thumbprint()}
	verifier := dpop.Verifier{Replay: dpop.NewMemoryReplayCache(1000, nil)}
	var origin string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, err := dpophttp.AccessTokenFromRequest(r)
		if err != nil || bindings[token] == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		proof, err := dpophttp.FromRequest(r)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Use the configured public origin and preserve encoded path separators.
		_, err = verifier.Verify(r.Context(), proof, dpop.Request{
			Method: r.Method, URI: origin + r.URL.EscapedPath(),
			AccessToken: token, Thumbprint: bindings[token],
		})
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	origin = "https://" + srv.Listener.Addr().String()
	srv.StartTLS()
	defer srv.Close()

	client := srv.Client()
	client.Transport = &dpophttp.Transport{
		Base:   client.Transport,
		Signer: signer,
		AccessToken: func(r *http.Request) (string, error) {
			if r.URL.Scheme+"://"+r.URL.Host != origin {
				return "", errors.New("unexpected destination")
			}
			return "access-token", nil
		},
	}
	resp, err := client.Get(origin + "/resource/a%2Fb")
	if err != nil {
		panic(err)
	}
	resp.Body.Close()
	fmt.Println(resp.Status)
	// Output: 204 No Content
}
