//go:build go1.27

package jwa

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
)

type asymmetricPublicKey interface {
	*rsa.PublicKey | *ecdsa.PublicKey | ed25519.PublicKey | *mldsa.PublicKey
}

type asymmetricPrivateKey interface {
	*rsa.PrivateKey | *ecdsa.PrivateKey | ed25519.PrivateKey | *mldsa.PrivateKey
}
