package main

import (
	"crypto/ed25519"
	"crypto/rsa"
	"errors"

	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwt"
)

var errKeys = errors.New("invalid verification key set")

// Accept complete, single-algorithm signing sets only. Skipping a key
// silently would change the meaning of an issuer's configuration.
func parseKeys(data []byte, alg jwa.Algorithm) (jwt.Keys, error) {
	keys, err := parseSnapshot(data, alg)
	if err != nil || len(keys) == 0 {
		return nil, errKeys
	}
	return keys, nil
}

func parseSnapshot(data []byte, alg jwa.Algorithm) (jwt.Keys, error) {
	set, err := jwk.ParseSet(data)
	if err != nil || len(set.Keys) > jwt.MaxCandidateKeys {
		return nil, errKeys
	}
	keys, err := jwt.KeysFromSet(set)
	if err != nil || len(keys) != len(set.Keys) {
		return nil, errKeys
	}
	for i, k := range keys {
		if !validText(k.ID) || k.Algorithm != "" && k.Algorithm != alg || !matches(k.Public, alg) {
			return nil, errKeys
		}
		keys[i].Algorithm = alg
	}
	return keys, nil
}

func matches(public any, alg jwa.Algorithm) bool {
	switch k := public.(type) {
	case ed25519.PublicKey:
		return alg == jwa.Ed25519
	case *rsa.PublicKey:
		switch alg {
		case jwa.RS256, jwa.RS384, jwa.RS512, jwa.PS256, jwa.PS384, jwa.PS512:
			return k.N.BitLen() >= 2048 && k.N.Bit(0) == 1
		}
	default:
		expected, err := jwa.ForKey(public)
		return err == nil && expected == alg
	}
	return false
}

func policy(alg jwa.Algorithm, keys jwt.Keys, issuer, audience string) *verifier {
	return &verifier{Verifier: &jwt.Verifier{
		Issuer: issuer, Audience: audience, Types: []string{"JWT"},
		Algorithms: []jwa.Algorithm{alg}, Keys: keys,
		MaxSize: jwt.DefaultMaxSize,
	}}
}
