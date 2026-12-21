package verification

import (
	"github.com/picatz/jose/pkg/dpop"
	"github.com/picatz/jose/pkg/jwe"
	"github.com/picatz/jose/pkg/jws"
	tok "github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
	"github.com/picatz/jose/pkg/jwtchain"
	"github.com/picatz/jose/x/jwehpke"
)

type V = tok.Verifier
type other struct {
	AnyIssuer bool
	Issuer    string
}

func (other) Verify(any, string) (*tok.Token, error) { return nil, nil }

type check interface {
	Verify(any, string) (*tok.Token, error)
}

func discarded(v *V, s *jws.Signature, m *jws.JSON, d jwe.Decrypter, p *dpop.Verifier, c *jwtchain.Policy, h jwehpke.Suite) {
	jwthttp.VerifyAuthorization(nil, tok.TypedVerifier[struct{}]{}, nil) // want "discarded error from jwthttp.VerifyAuthorization"
	tok.TypedVerifier[struct{}]{}.VerifyBearer(nil, "")                  // want "discarded error from jwt.TypedVerifier.VerifyBearer"
	tok.TypedVerifier[struct{}]{}.Verify(nil, "")                        // want "discarded error from jwt.TypedVerifier.Verify"
	v.Verify(nil, "")                                                    // want "discarded error from jwt.Verifier.Verify"
	token, _ := v.Verify(nil, "")                                        // want "discarded error from jwt.Verifier.Verify"
	_, _ = (*V).Verify(v, nil, "")                                       // want "discarded error from jwt.Verifier.Verify"
	var claims, _ = tok.VerifyAs[struct{}](nil, v, "")                   // want "discarded error from jwt.VerifyAs"
	_, _ = token, claims
	_ = (s.Verify(nil))                 // want "discarded error from jws.Signature.Verify"
	_, _ = s.Verify(nil), s.Verify(nil) // want "discarded error from jws.Signature.Verify" "discarded error from jws.Signature.Verify"
	go s.Verify(nil)                    // want "discarded error from jws.Signature.Verify"
	defer m.Verify(nil)                 // want "discarded error from jws.JSON.Verify"
	_, _ = p.Verify(nil, "", nil)       // want "discarded error from dpop.Verifier.Verify"
	c.Verify(nil, "")                   // want "discarded error from jwtchain.Policy.Verify"
	c.VerifyChain(nil, nil)             // want "discarded error from jwtchain.Policy.VerifyChain"
	_, _, _ = d.Decrypt("")             // want "discarded error from jwe.Decrypter.Decrypt"
	d.DecryptMessage(nil)               // want "discarded error from jwe.Decrypter.DecryptMessage"
	d.DecryptJSONWithAAD(nil, nil)      // want "discarded error from jwe.Decrypter.DecryptJSONWithAAD"
	d.DecryptJSON(nil)                  // want "discarded error from jwe.Decrypter.DecryptJSON"
	h.Decrypt(nil, "")                  // want "discarded error from jwehpke.Suite.Decrypt"
	h.DecryptJSON(nil, nil, nil)        // want "discarded error from jwehpke.Suite.DecryptJSON"
}
func checked(v *V, i check, d jwe.Decrypter) error {
	if _, err := v.Verify(nil, ""); err != nil {
		return err
	}
	if _, _, err := d.Decrypt(""); err != nil {
		return err
	}
	other{}.Verify(nil, "")
	i.Verify(nil, "")
	_, err := tok.VerifyAs[struct{}](nil, v, "")
	return err
}
func options(dynamic bool) {
	const yes = true
	_ = V{Issuer: "issuer", AnyIssuer: yes}               // want "AnyIssuer disables"
	_ = &tok.Verifier{AnyAudience: true, Audience: "api"} // want "AnyAudience disables"
	_ = V{AnyAudience: true, Issuer: "issuer"}
	_ = V{AnyIssuer: false, Issuer: "issuer"}
	_ = V{AnyIssuer: dynamic, Issuer: "issuer"}
	_ = other{AnyIssuer: true, Issuer: "issuer"}
}
func parsed(raw string, v *V) {
	t, err := tok.Parse(raw)
	if err != nil {
		return
	}
	_ = t.Claims
	tok.NewContext(nil, t) // want "jwt.Parse does not verify"
	var a, _ = tok.Parse(raw)
	tok.NewContext(nil, a) // want "jwt.Parse does not verify"
	b, _ := tok.Parse(raw)
	b, err = v.Verify(nil, raw)
	if err == nil {
		tok.NewContext(nil, b)
	}
	{
		t, err := v.Verify(nil, raw)
		if err == nil {
			tok.NewContext(nil, t)
		}
	}
}

func profile(dynamic bool, types []string) {
	const enabled = true
	type Access = tok.Verifier
	_ = Access{RequireAccessToken: enabled, AnyIssuer: true}   // want "AnyIssuer conflicts"
	_ = Access{RequireAccessToken: true, AnyAudience: enabled} // want "AnyAudience conflicts"
	_ = Access{RequireAccessToken: true, AllowNoExpiry: true}  // want "AllowNoExpiry conflicts"
	_ = Access{RequireAccessToken: true, Types: []string{}}    // want "requires nil Types"
	_ = &Access{
		RequireAccessToken: true,
		Issuer:             "issuer",
		AnyIssuer:          true, // want "AnyIssuer conflicts"
		Audience:           "api",
		AnyAudience:        true,                 // want "AnyAudience conflicts"
		Types:              ([]string{"at+jwt"}), // want "requires nil Types"
	}
	_ = Access{RequireAccessToken: true, Types: []string(nil), AllowNoExpiry: false}
	_ = Access{RequireAccessToken: false, Types: []string{"JWT"}}
	_ = Access{RequireAccessToken: true, Types: nil}
	_ = Access{RequireAccessToken: true, Types: types, AnyIssuer: dynamic}
	_ = Access{RequireAccessToken: dynamic, AnyIssuer: true}
}
