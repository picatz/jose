package assertions

import (
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwk"
	tok "github.com/picatz/jose/pkg/jwt"
)

type Claims = tok.ClaimsSet
type Other tok.ClaimsSet

func check(c Claims, h header.Parameters, name string, other Other) {
	_ = c[name].(string)    // want "single-value assertion on ClaimsSet"
	_ = (h["alg"]).(string) // want "single-value assertion on Parameters"
	_ = c["aud"].([]string) // want "single-value assertion on ClaimsSet"
	_, _ = c["aud"].([]string)
	var _, ok = h["typ"].(string)
	_ = ok
	if sub, valid := c[tok.Subject].(string); valid {
		_ = sub
	}
	switch c["aud"].(type) {
	case string, []string:
	}
	_ = other[name].(string)
	_ = map[string]any{}[name].(string)
}

func readKey(key jwk.Key) {
	_ = key[jwk.KeyID].(string) // want "single-value assertion on Key"
	_, _ = key[jwk.KeyID].(string)
	switch key[jwk.KeyType].(type) {
	case string:
	}
}
