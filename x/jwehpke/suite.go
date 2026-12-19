//go:build go1.26

package jwehpke

import (
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/picatz/jose/pkg/jwa"
)

// A Suite pins the permitted algorithms for a recipient. The zero value
// is invalid. A Suite can be reused concurrently without modification.
type Suite struct {
	// Algorithm is the exact HPKE "alg" identifier, such as "HPKE-3".
	Algorithm jwa.Algorithm
	// Encryption must be empty for Integrated Encryption. For algorithms
	// ending in "-KE", choose jwa.A128GCM, jwa.A192GCM or jwa.A256GCM.
	Encryption jwa.ContentEncryption
	// KeyID, if nonempty, is emitted and required as the protected "kid".
	KeyID string
}

var (
	// ErrSuite indicates unsupported settings or a key of the wrong kind.
	ErrSuite = errors.New("jwehpke: invalid suite or key")
	// ErrDecrypt covers malformed messages, policy mismatches and authentication failures.
	ErrDecrypt = errors.New("jwehpke: decryption failed")
)

type params struct {
	kem     hpke.KEM
	kdf     hpke.KDF
	aead    hpke.AEAD
	cekSize int
}

// Tables 1 and 2 of hpke-encrypt and Tables 1–4 of hpke-pq-pqt.
// Only the listed algorithms have a Key Encryption form.
func (s Suite) params() (params, error) {
	var p params
	if !utf8.ValidString(s.KeyID) {
		return params{}, ErrSuite
	}
	switch s.Algorithm {
	case "HPKE-0", "HPKE-0-KE":
		p.kem, p.kdf, p.aead = hpke.DHKEM(ecdh.P256()), hpke.HKDFSHA256(), hpke.AES128GCM()
	case "HPKE-1", "HPKE-1-KE":
		p.kem, p.kdf, p.aead = hpke.DHKEM(ecdh.P384()), hpke.HKDFSHA384(), hpke.AES256GCM()
	case "HPKE-2", "HPKE-2-KE":
		p.kem, p.kdf, p.aead = hpke.DHKEM(ecdh.P521()), hpke.HKDFSHA512(), hpke.AES256GCM()
	case "HPKE-3", "HPKE-3-KE":
		p.kem, p.kdf, p.aead = hpke.DHKEM(ecdh.X25519()), hpke.HKDFSHA256(), hpke.AES128GCM()
	case "HPKE-4":
		p.kem, p.kdf, p.aead = hpke.DHKEM(ecdh.X25519()), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305()
	case "HPKE-7", "HPKE-7-KE":
		p.kem, p.kdf, p.aead = hpke.DHKEM(ecdh.P256()), hpke.HKDFSHA256(), hpke.AES256GCM()
	case "HPKE-8", "HPKE-8-KE":
		p.kem, p.kdf, p.aead = hpke.MLKEM768P256(), hpke.SHAKE256(), hpke.AES256GCM()
	case "HPKE-9", "HPKE-9-KE":
		p.kem, p.kdf, p.aead = hpke.MLKEM768X25519(), hpke.SHAKE256(), hpke.AES256GCM()
	case "HPKE-10", "HPKE-10-KE":
		p.kem, p.kdf, p.aead = hpke.MLKEM1024P384(), hpke.SHAKE256(), hpke.AES256GCM()
	case "HPKE-12", "HPKE-12-KE":
		p.kem, p.kdf, p.aead = hpke.MLKEM768(), hpke.SHAKE256(), hpke.AES256GCM()
	case "HPKE-13", "HPKE-13-KE":
		p.kem, p.kdf, p.aead = hpke.MLKEM1024(), hpke.SHAKE256(), hpke.AES256GCM()
	default:
		return params{}, ErrSuite
	}
	if strings.HasSuffix(string(s.Algorithm), "-KE") {
		switch s.Encryption {
		case jwa.A128GCM:
			p.cekSize = 16
		case jwa.A192GCM:
			p.cekSize = 24
		case jwa.A256GCM:
			p.cekSize = 32
		default:
			return params{}, ErrSuite
		}
	} else if s.Encryption != "" {
		return params{}, ErrSuite
	}
	return p, nil
}

// Section 6.1 binds the content algorithm to the HPKE key schedule.
// Integrated Encryption uses empty info and authenticates the header as AAD.
func (s Suite) info() []byte {
	if s.Encryption == "" {
		return nil
	}
	return []byte("JOSE-HPKE rcpt\xff" + string(s.Encryption) + "\xff")
}
