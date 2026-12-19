//go:build go1.27 && !fips140v1.0

package jws_test

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
)

func TestMLDSASigningInput(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			key, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			signer := opaqueSigner{key}
			alg, err := jwa.ForKey(signer)
			if err != nil {
				t.Fatal(err)
			}
			payload := []byte{0, 1, '.', 255}
			signed, err := jws.New(header.Parameters{header.Algorithm: alg}, payload, signer)
			if err != nil {
				t.Fatal(err)
			}
			compact := signed.String()
			input := compact[:strings.LastIndexByte(compact, '.')]
			if err := mldsa.Verify(key.PublicKey(), []byte(input), signed.Signature, nil); err != nil {
				t.Fatal(err)
			}
			detached, err := signed.Detached()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := jws.ParseDetached(detached, payload)
			if err != nil {
				t.Fatal(err)
			}
			if err := parsed.Verify(key.PublicKey()); err != nil {
				t.Fatal(err)
			}
			wrong := mldsa.MLDSA44()
			if params == wrong {
				wrong = mldsa.MLDSA65()
			}
			other, err := mldsa.GenerateKey(wrong)
			if err != nil {
				t.Fatal(err)
			}
			if err := parsed.Verify(other.PublicKey()); !errors.Is(err, jws.ErrAlgorithm) {
				t.Fatalf("wrong parameter set: %v", err)
			}
			contextual, err := key.Sign(nil, []byte(input), &mldsa.Options{Context: "other"})
			if err != nil {
				t.Fatal(err)
			}
			for name, sig := range map[string][]byte{"nonempty context": contextual, "short": signed.Signature[1:], "long": append(signed.Signature, 0)} {
				parsed.Signature = sig
				if err := parsed.Verify(key.PublicKey()); !errors.Is(err, jws.ErrSignature) {
					t.Errorf("%s: %v", name, err)
				}
			}
		})
	}
}

type failedMLDSASigner struct {
	crypto.Signer
	err error
}

func (s failedMLDSASigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return []byte("short"), s.err
}

func TestMLDSASignerErrors(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	h := header.Parameters{header.Algorithm: jwa.MLDSA44}
	if _, err := jws.New(h, nil, failedMLDSASigner{key, nil}); err == nil {
		t.Error("accepted short signer output")
	}
	offline := errors.New("signer offline")
	if _, err := jws.New(h, nil, failedMLDSASigner{key, offline}); !errors.Is(err, offline) || errors.Is(err, jws.ErrAlgorithm) {
		t.Fatalf("signer failure: %v", err)
	}
}
