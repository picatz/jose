//go:build jwkfixture

package run

import (
	"encoding/base64"
	"encoding/json/v2"

	"github.com/picatz/jose/pkg/jwk"
)

// Load the issuer's trusted public key from the host fixture.
func loadKey(_, raw string) (any, error) {
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	var key jwk.Key
	if err := json.Unmarshal(data, &key); err != nil {
		return nil, err
	}
	return jwk.PublicKey(key)
}
