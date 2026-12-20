package readclaims

import "github.com/picatz/jose/pkg/jwt"

func read(raw string, v *jwt.Verifier) {
	parsed, err := jwt.Parse(raw)
	if err == nil {
		_ = parsed.Claims // want "claims from jwt.Parse are unverified"
	}
	verified, err := v.Verify(nil, raw)
	if err == nil {
		_ = verified.Claims
	}
}
