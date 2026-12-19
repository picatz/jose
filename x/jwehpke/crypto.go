package jwehpke

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"

	"github.com/picatz/jose/internal/base64url"
	"github.com/picatz/jose/internal/strictjson"
)

func (s Suite) seal(key hpke.PublicKey, plaintext, aad []byte) (message, error) {
	p, err := s.params()
	if err != nil || key == nil || key.KEM().ID() != p.kem.ID() {
		return message{}, ErrSuite
	}
	enc, sender, err := hpke.NewSender(key, p.kdf, p.aead, s.info())
	if err != nil {
		return message{}, err
	}
	h := map[string]string{"alg": string(s.Algorithm)}
	if s.KeyID != "" {
		h["kid"] = s.KeyID
	}
	if p.cekSize != 0 {
		h["enc"] = string(s.Encryption)
		h["ek"] = base64url.Encode(enc)
	}
	protected, err := strictjson.Marshal(h)
	if err != nil {
		return message{}, err
	}
	m := message{Protected: base64url.Encode(protected)}
	if aad != nil {
		encoded := base64url.Encode(aad)
		m.AAD = &encoded
	}
	if p.cekSize == 0 {
		ciphertext, err := sender.Seal(m.authData(), plaintext)
		if err != nil {
			return message{}, err
		}
		m.EncryptedKey = base64url.Encode(enc)
		m.Ciphertext = base64url.Encode(ciphertext)
		return m, nil
	}

	cek := make([]byte, p.cekSize)
	rand.Read(cek)
	wrapped, err := sender.Seal(nil, cek)
	if err != nil {
		return message{}, err
	}
	gcm, err := contentCipher(cek)
	if err != nil {
		return message{}, err
	}
	// NewGCMWithRandomNonce prepends a 96-bit IV and appends a 128-bit tag.
	sealed := gcm.Seal(nil, nil, plaintext, m.authData())
	m.EncryptedKey = base64url.Encode(wrapped)
	m.IV = base64url.Encode(sealed[:12])
	m.Ciphertext = base64url.Encode(sealed[12 : len(sealed)-16])
	m.Tag = base64url.Encode(sealed[len(sealed)-16:])
	return m, nil
}

func contentCipher(cek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (s Suite) open(key hpke.PrivateKey, m message) ([]byte, error) {
	p, err := s.params()
	if err != nil || key == nil || key.KEM().ID() != p.kem.ID() {
		return nil, ErrSuite
	}
	header, err := base64url.Decode(m.Protected)
	if err != nil {
		return nil, ErrDecrypt
	}
	h, err := object(header)
	if err != nil || h["alg"] != string(s.Algorithm) || s.KeyID != "" && h["kid"] != s.KeyID {
		return nil, ErrDecrypt
	}
	for name := range h {
		switch name {
		case "alg", "kid":
		case "enc", "ek":
			if p.cekSize == 0 {
				return nil, ErrDecrypt
			}
		default:
			return nil, ErrDecrypt
		}
	}
	encrypted, err := base64url.Decode(m.EncryptedKey)
	if err != nil || len(encrypted) == 0 {
		return nil, ErrDecrypt
	}
	ciphertext, err := base64url.Decode(m.Ciphertext)
	if err != nil {
		return nil, ErrDecrypt
	}
	enc := encrypted
	if p.cekSize != 0 {
		if h["enc"] != string(s.Encryption) || len(encrypted) != p.cekSize+16 {
			return nil, ErrDecrypt
		}
		enc, err = base64url.Decode(h["ek"])
		if err != nil || len(enc) == 0 {
			return nil, ErrDecrypt
		}
	} else if m.IV != "" || m.Tag != "" {
		return nil, ErrDecrypt
	}
	recipient, err := hpke.NewRecipient(enc, key, p.kdf, p.aead, s.info())
	if err != nil {
		return nil, ErrDecrypt
	}
	if p.cekSize == 0 {
		plaintext, err := recipient.Open(m.authData(), ciphertext)
		if err != nil {
			return nil, ErrDecrypt
		}
		return plaintext, nil
	}
	cek, err := recipient.Open(nil, encrypted)
	if err != nil || len(cek) != p.cekSize {
		return nil, ErrDecrypt
	}
	iv, err := base64url.Decode(m.IV)
	if err != nil || len(iv) != 12 {
		return nil, ErrDecrypt
	}
	tag, err := base64url.Decode(m.Tag)
	if err != nil || len(tag) != 16 {
		return nil, ErrDecrypt
	}
	gcm, err := contentCipher(cek)
	if err != nil {
		return nil, ErrDecrypt
	}
	sealed := append(append(iv, ciphertext...), tag...)
	plaintext, err := gcm.Open(nil, nil, sealed, m.authData())
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}
