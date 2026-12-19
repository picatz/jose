//go:build go1.26

package jwehpke

import (
	"crypto/hpke"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/picatz/jose/internal/base64url"
	"github.com/picatz/jose/internal/strictjson"
)

// A message retains the encoded segments, including the exact AAD input.
type message struct {
	Protected    string  `json:"protected"`
	EncryptedKey string  `json:"encrypted_key"`
	IV           string  `json:"iv,omitempty"`
	Ciphertext   string  `json:"ciphertext"`
	Tag          string  `json:"tag,omitempty"`
	AAD          *string `json:"aad,omitempty"`
}

func (m message) authData() []byte {
	if m.AAD == nil {
		return []byte(m.Protected)
	}
	return []byte(m.Protected + "." + *m.AAD)
}

// Encrypt returns a compact JWE.
func (s Suite) Encrypt(key hpke.PublicKey, plaintext []byte) (string, error) {
	m, err := s.seal(key, plaintext, nil)
	if err != nil {
		return "", err
	}
	return strings.Join([]string{m.Protected, m.EncryptedKey, m.IV, m.Ciphertext, m.Tag}, "."), nil
}

// Decrypt authenticates and decrypts a compact JWE.
func (s Suite) Decrypt(key hpke.PrivateKey, compact string) ([]byte, error) {
	parts := strings.SplitN(compact, ".", 6)
	if len(parts) != 5 {
		return nil, ErrDecrypt
	}
	m := message{Protected: parts[0], EncryptedKey: parts[1], IV: parts[2], Ciphertext: parts[3], Tag: parts[4]}
	return s.open(key, m)
}

// EncryptJSON returns a flattened JWE. A nil aad omits external additional
// authenticated data. A non-nil empty slice authenticates an empty field.
func (s Suite) EncryptJSON(key hpke.PublicKey, plaintext, aad []byte) ([]byte, error) {
	m, err := s.seal(key, plaintext, aad)
	if err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

// DecryptJSON authenticates a flattened JWE and requires exactly the
// expected external aad. Pass nil to require its absence.
func (s Suite) DecryptJSON(key hpke.PrivateKey, data, aad []byte) ([]byte, error) {
	fields, err := object(data)
	if err != nil {
		return nil, ErrDecrypt
	}
	m := message{}
	for name, value := range fields {
		switch name {
		case "protected":
			m.Protected = value
		case "encrypted_key":
			m.EncryptedKey = value
		case "ciphertext":
			m.Ciphertext = value
		case "iv":
			m.IV = value
		case "tag":
			m.Tag = value
		case "aad":
			m.AAD = &value
		default:
			return nil, ErrDecrypt
		}
	}
	if _, ok := fields["ciphertext"]; !ok {
		return nil, ErrDecrypt
	}
	if (m.AAD == nil) != (aad == nil) || aad != nil && *m.AAD != base64url.Encode(aad) {
		return nil, ErrDecrypt
	}
	return s.open(key, m)
}

// Decode by exact member name. Struct decoding also matches case variants
// and can silently accept null in place of a string.
func object(data []byte) (map[string]string, error) {
	if !utf8.Valid(data) || strictjson.CheckDuplicates(data) != nil {
		return nil, ErrDecrypt
	}
	var raw map[string]any
	if json.Unmarshal(data, &raw) != nil || raw == nil {
		return nil, ErrDecrypt
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		str, ok := v.(string)
		if !ok {
			return nil, ErrDecrypt
		}
		out[k] = str
	}
	return out, nil
}
