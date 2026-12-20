//go:build !fips140v1.0

package akp

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"reflect"
)

const Available = true

func parameters(alg string) mldsa.Parameters {
	switch alg {
	case MLDSA44:
		return mldsa.MLDSA44()
	case MLDSA65:
		return mldsa.MLDSA65()
	case MLDSA87:
		return mldsa.MLDSA87()
	}
	return mldsa.Parameters{}
}

// PublicKeySize returns zero for unsupported algorithms.
func PublicKeySize(alg string) int {
	return parameters(alg).PublicKeySize()
}

// GenerateKey creates a matching signing key for josetest.
func GenerateKey(alg string) (crypto.Signer, error) {
	return mldsa.GenerateKey(parameters(alg))
}

func Parse(alg string, pub, seed []byte) (any, error) {
	params := parameters(alg)
	if params.PublicKeySize() == 0 {
		return nil, ErrKey
	}
	public, err := mldsa.NewPublicKey(params, pub)
	if err != nil {
		return nil, err
	}
	if seed == nil {
		return public, nil
	}
	private, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, err
	}
	if !public.Equal(private.PublicKey()) {
		return nil, errors.New("AKP public key does not match seed")
	}
	return private, nil
}

func Algorithm(key any) string {
	// Parameters panics on an uninitialized public key.
	if k, ok := key.(*mldsa.PublicKey); ok && k != nil && !reflect.ValueOf(k).Elem().IsZero() {
		return k.Parameters().String()
	}
	return ""
}

func Encode(key any) (string, []byte) {
	if alg := Algorithm(key); alg != "" {
		return alg, key.(*mldsa.PublicKey).Bytes()
	}
	return "", nil
}

// Sign uses pure ML-DSA with an empty context (RFC 9964 §5).
func Sign(alg string, key any, input []byte) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok || InvalidPrivate(key) {
		return nil, ErrKey
	}
	// A direct call lets the compiler keep the large public key copy on
	// the stack. Opaque signers still provide their key through crypto.Signer.
	var pub *mldsa.PublicKey
	if sk, ok := signer.(*mldsa.PrivateKey); ok {
		pub = sk.PublicKey()
	} else {
		pub, _ = signer.Public().(*mldsa.PublicKey)
	}
	if alg == "" || Algorithm(pub) != alg {
		return nil, ErrKey
	}
	sig, err := signer.Sign(rand.Reader, input, &mldsa.Options{})
	if err != nil {
		return nil, err
	}
	if len(sig) != pub.Parameters().SignatureSize() {
		return nil, errors.New("wrong ML-DSA signature length")
	}
	return sig, nil
}

// Verify binds the protected algorithm to the key before checking the signature.
func Verify(alg string, key any, input, sig []byte) error {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok || alg == "" || Algorithm(pub) != alg {
		return ErrKey
	}
	return mldsa.Verify(pub, input, sig, nil)
}
