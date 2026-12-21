//go:build !jwkfixture

package run

import (
	"crypto/x509"
	"encoding/base64"
)

func loadKey(raw, _ string) (any, error) {
	der, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	return x509.ParsePKIXPublicKey(der)
}
