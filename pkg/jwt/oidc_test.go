package jwt_test

import (
	"testing"

	"github.com/picatz/jose/pkg/jws"
)

func TestLoginSubject(t *testing.T) {
	f := newVerifierFixture(t)
	client := f.verifier.Audience
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
		want string
	}{
		{"single", nil, "alice"},
		{"array", func(c map[string]any) { c["aud"] = []string{client} }, "alice"},
		{"additional audience", func(c map[string]any) { c["aud"] = []string{client, "other"}; c["azp"] = client }, ""},
		{"presenter", func(c map[string]any) { c["azp"] = client }, "alice"},
		{"different presenter", func(c map[string]any) { c["azp"] = "other" }, ""},
		{"null presenter", func(c map[string]any) { c["azp"] = nil }, ""},
		{"wrong nonce", func(c map[string]any) { c["nonce"] = "different" }, ""},
		{"missing nonce", func(c map[string]any) { delete(c, "nonce") }, ""},
		{"missing issued at", func(c map[string]any) { delete(c, "iat") }, ""},
		{"missing subject", func(c map[string]any) { delete(c, "sub") }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := f.sign(t, func(_ jws.Header, c map[string]any) {
				c["aud"], c["nonce"] = client, "expected"
				if tc.edit != nil {
					tc.edit(c)
				}
			})
			token, err := f.verifier.Verify(t.Context(), raw)
			if err != nil {
				t.Fatal(err)
			}
			got, err := loginSubject(token.Claims, client, "expected")
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Fatalf("loginSubject = %q, %v", got, err)
			}
		})
	}
}
