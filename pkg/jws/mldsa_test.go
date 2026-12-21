//go:build !fips140v1.0

package jws_test

import (
	"crypto"
	"crypto/mldsa"
	"encoding/base64"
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
			signer := clearingSigner{key}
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

func TestMLDSASignerBinding(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	for _, signer := range []crypto.Signer{key, opaqueSigner{key}, (*mldsa.PrivateKey)(nil), new(mldsa.PrivateKey)} {
		if got, err := jws.New(jws.Header{header.Algorithm: jwa.MLDSA65}, nil, signer); got != nil || !errors.Is(err, jws.ErrAlgorithm) {
			t.Errorf("mismatched %T: got %v, %v", signer, got, err)
		}
	}
}

// Exercise both in-memory keys and signers that discard their input after
// signing. Check the serialized message independently of the JOSE parser.
func FuzzMLDSACompact(f *testing.F) {
	var keys []*mldsa.PrivateKey
	for i, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key, err := mldsa.GenerateKey(p)
		if err != nil {
			f.Fatal(err)
		}
		keys = append(keys, key)
		f.Add(uint8(i), false, []byte{})
		f.Add(uint8(i), true, []byte{0, 255, '.', '\n'})
	}
	f.Fuzz(func(t *testing.T, index uint8, external bool, payload []byte) {
		if len(payload) > 16<<10 {
			return
		}
		key := keys[int(index)%len(keys)]
		pub := key.PublicKey()
		var signer crypto.Signer = key
		if external {
			signer = clearingSigner{key}
		}
		signed, err := jws.New(jws.Header{header.Algorithm: jwa.Algorithm(pub.Parameters().String())}, payload, signer)
		if err != nil {
			t.Fatal(err)
		}
		raw := signed.String()
		input, _, ok := strings.Cut(raw, ".")
		if !ok {
			t.Fatal("missing header")
		}
		input += "." + base64.RawURLEncoding.EncodeToString(payload)
		if raw != input+"."+base64.RawURLEncoding.EncodeToString(signed.Signature) {
			t.Fatal("compact encoding changed")
		}
		if err := mldsa.Verify(pub, []byte(input), signed.Signature, nil); err != nil {
			t.Fatal(err)
		}
		parsed, err := jws.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := parsed.Verify(pub); err != nil {
			t.Fatal(err)
		}
		parsed.Payload = append(parsed.Payload, 0)
		if err := parsed.Verify(pub); !errors.Is(err, jws.ErrSignature) {
			t.Fatalf("changed payload: %v", err)
		}
	})
}
