package jws_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
)

// Sign a message, transmit the compact JWS and verify it before reading
// the payload.
func Example() {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	signed, err := jws.New(jws.Header{header.Algorithm: jwa.ES256}, []byte("Hello, JWS!"), private)
	if err != nil {
		panic(err)
	}
	received, err := jws.Parse(signed.String())
	if err != nil {
		panic(err)
	}
	if err := received.Verify(&private.PublicKey); err != nil {
		panic(err)
	}
	fmt.Println(string(received.Payload))
	// Output: Hello, JWS!
}

func ExampleNew_textPayload() {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	signed, err := jws.New(jws.Header{header.Algorithm: jwa.HS256}, []byte("hello"), key)
	if err != nil {
		panic(err)
	}
	if err := signed.Verify(key); err != nil {
		panic(err)
	}
	fmt.Println(string(signed.Payload))
	// Output: hello
}

// A signed empty payload still has a signature.
func ExampleNew_emptyPayload() {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	signed, err := jws.New(jws.Header{header.Algorithm: jwa.HS256}, nil, key)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(signed.Payload), len(signed.Signature))
	// Output: 0 32
}

// ExampleNew_unsecured shows an unsecured JWS (algorithm "none"), which
// can be created but never verifies.
func ExampleNew_unsecured() {
	header := jws.Header{
		header.Algorithm: jwa.None,
	}

	payload := []byte("This message has no signature")

	token, err := jws.New(header, payload, nil)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Unsecured JWS: %s\n", token.String())

	// An unsecured JWS carries no signature, so Verify always refuses it.
	if err := token.Verify(nil); err != nil {
		fmt.Println("Verify refused it:", err)
	}

	// Output:
	// Unsecured JWS: eyJhbGciOiJub25lIn0.VGhpcyBtZXNzYWdlIGhhcyBubyBzaWduYXR1cmU.
	// Verify refused it: jws: unsecured JWS (alg "none") has no signature to verify
}

// ExampleSignJSON signs one payload for two verifiers and checks it the way
// a receiver holding only one of the keys would.
func ExampleSignJSON() {
	current := []byte("current-key-of-at-least-32-bytes")
	next := []byte("next-key-also-at-least-32-bytes!")

	signed, err := jws.SignJSON([]byte(`{"hello":"world"}`),
		jws.JSONSigner{Protected: jws.Header{header.Algorithm: jwa.HS256, header.KeyID: "current"}, Key: current},
		jws.JSONSigner{Protected: jws.Header{header.Algorithm: jwa.HS256, header.KeyID: "next"}, Key: next},
	)
	if err != nil {
		panic(err)
	}
	general, err := signed.General()
	if err != nil {
		panic(err)
	}

	received, err := jws.ParseJSON(general)
	if err != nil {
		panic(err)
	}
	index, err := received.Verify(next)
	if err != nil {
		panic(err)
	}
	fmt.Println(received.Signatures[index].Protected[header.KeyID], string(received.Payload))

	// Output:
	// next {"hello":"world"}
}

// A detached JWS leaves the payload out of the token, so the content can
// travel on its own, here signed as is with "b64": false (RFC 7797).
func ExampleParseDetached() {
	key := []byte("example-hs256-secret-of-32-bytes")
	body := []byte(`{"amount":"10.00"}`)

	signed, err := jws.New(jws.Header{
		header.Algorithm:              jwa.HS256,
		header.Base64URLEncodePayload: false,
		header.Critical:               []string{header.Base64URLEncodePayload},
	}, body, key)
	if err != nil {
		panic(err)
	}
	token, err := signed.Detached()
	if err != nil {
		panic(err)
	}

	received, err := jws.ParseDetached(token, body)
	if err != nil {
		panic(err)
	}
	fmt.Println(received.Verify(key) == nil)
	// Output: true
}

// Detached leaves the payload out of the token ("header..signature", RFC 7515
// Appendix F), so large or already-transported content is not sent twice.
// The receiver supplies the payload to [jws.ParseDetached].
func ExampleSignature_Detached() {
	key := []byte("example-hs256-secret-of-32-bytes")
	content := []byte("a large document sent separately")

	signed, err := jws.New(jws.Header{header.Algorithm: jwa.HS256}, content, key)
	if err != nil {
		panic(err)
	}
	token, err := signed.Detached()
	if err != nil {
		panic(err)
	}
	fmt.Println(token)

	received, err := jws.ParseDetached(token, content)
	if err != nil {
		panic(err)
	}
	fmt.Println("verified:", received.Verify(key) == nil)

	// A different payload does not verify.
	other, _ := jws.ParseDetached(token, []byte("a different document"))
	fmt.Println("tampered:", errors.Is(other.Verify(key), jws.ErrSignature))
	// Output:
	// eyJhbGciOiJIUzI1NiJ9..ChpjPdfOblqqHxheocvJtMC8QEB45LV0vDrqCDtAwSU
	// verified: true
	// tampered: true
}
