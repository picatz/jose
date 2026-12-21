//go:build js && wasm

// Command wasm exposes one application-specific JWT verifier to JavaScript.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"syscall/js"

	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

type identity struct {
	Subject string `json:"sub"`
}

func main() {
	// The loader passes a unique rendezvous name for each instance.
	if len(os.Args) != 2 {
		return
	}
	config := js.Global().Get(os.Args[1])
	encoded := config.Get("publicKey").String()
	key, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return
	}
	v := jwt.TypedVerifier[identity]{Verifier: &jwt.Verifier{
		Issuer: config.Get("issuer").String(), Audience: config.Get("audience").String(),
		Types: []string{"JWT"}, Algorithms: []jwa.Algorithm{jwa.Ed25519},
		Keys: jwt.Keys{{Public: ed25519.PublicKey(key), Algorithm: jwa.Ed25519}},
	}}
	verify := js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) != 1 || args[0].Type() != js.TypeString {
			return nil
		}
		claims, err := v.VerifyBearer(context.Background(), args[0].String())
		if err != nil || claims.Subject == "" {
			return nil
		}
		return claims.Subject
	})
	defer verify.Release()
	done := make(chan struct{})
	stop := js.FuncOf(func(js.Value, []js.Value) any { close(done); return nil })
	defer stop.Release()
	config.Call("ready", verify, stop)
	<-done
}
