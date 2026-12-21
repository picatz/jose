package example

import (
	"github.com/picatz/jose/pkg/header"
	tok "github.com/picatz/jose/pkg/jwt"
)

type Claims = tok.ClaimsSet
type Other tok.ClaimsSet

func example() {
	c := Claims{"iss": "example", "custom": true} // want "use tok.Issuer"
	_ = c["sub"]                                  // want "use tok.Subject"
	_ = header.Parameters{"alg": "EdDSA"}         // want "use header.Algorithm"
	_ = c[tok.Subject]
	_ = c["jti"]
	_ = c["exp"]
	_ = map[string]any{"iss": 1}
	_ = Other{"sub": 2}
	tok := 3
	_ = tok
	_ = c["iss"]
}

func oauth(c Claims) {
	_ = c["scope"]                    // want "use tok.Scope"
	_ = c["client_id"]                // want "use tok.ClientID"
	_ = c["cnf"]                      // want "use tok.Confirmation"
	_ = c["act"]                      // want "use tok.Actor"
	_ = c["may_act"]                  // want "use tok.MayAct"
	_ = Claims{"client_id": "orders"} // want "use tok.ClientID"
	_ = map[string]any{"scope": "read"}
	_ = Other{"act": true}
	tok := 3
	_ = tok
	_ = c["scope"]
}
