package dpophttp

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestNonceChallenge(t *testing.T) {
	for field, want := range map[string]bool{
		`DPoP error="use_dpop_nonce"`:                                  true,
		`Bearer realm="api", DPoP realm="a,b", ERROR = use_dpop_nonce`: true,
		`dpop error=use_dpop_nonce, Basic realm="x"`:                   true,
		`DPoP error="use_dpop_nonce", error="something_else"`:          false,
		`DPoP error_description="use_dpop_nonce"`:                      false,
		`DPoP error="use_dpop_nonce_later"`:                            false,
		`DPoP realm="api", Bearer error="use_dpop_nonce"`:              false,
		`Bearer realm="a, DPoP error=use_dpop_nonce, b"`:               false,
		`DPoP error="use_dpop_nonce`:                                   false,
	} {
		if got := nonceChallenge(field); got != want {
			t.Errorf("%q: got %v", field, got)
		}
	}
}

func TestAuthorizationServerChallenge(t *testing.T) {
	for body, want := range map[string]bool{
		`{"error":"use_dpop_nonce"}`:                             true,
		`{"error_description":"use_dpop_nonce"}`:                 false,
		`{"error":"use_dpop_nonce","error":"invalid_grant"}`:     false,
		`{"error":"use_dpop_nonce"} trailing`:                    false,
		`{"ERROR":"use_dpop_nonce"}`:                             false,
		`{"error":"use_dpop_nonce"}` + strings.Repeat(" ", 4096): false,
	} {
		resp := &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader(body))}
		if got := asksForNonce(resp); got != want {
			t.Errorf("challenge = %v, want %v", got, want)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(got) != body {
			t.Error("response body changed")
		}
	}
}

func TestRemember(t *testing.T) {
	var cache memoryNonces
	var scope NonceScope
	for _, values := range [][]string{{"a", "b"}, {""}, {"a b"}, {`"`}, {`\`}, {"abc\x7f"}, {strings.Repeat("x", maxNonceBytes+1)}} {
		resp := &http.Response{Header: http.Header{http.CanonicalHeaderKey("DPoP-Nonce"): values}}
		if remember(t.Context(), &cache, scope, resp) != "" || cache.Nonce(t.Context(), scope) != "" {
			t.Error("remembered invalid nonce")
		}
	}
	for i := range maxScopes + 1 {
		cache.SetNonce(t.Context(), NonceScope{Origin: string(rune('a' + i))}, "nonce")
	}
	if len(cache.entries) != maxScopes {
		t.Fatalf("got %d entries", len(cache.entries))
	}
}
