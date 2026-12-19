package dpophttp

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/picatz/jose/internal/httpauth"
	"github.com/picatz/jose/pkg/dpop"
)

// Transport is an [http.RoundTripper] that attaches a fresh DPoP proof to
// every request and, when AccessToken is set, the DPoP-bound access token.
//
// It remembers the latest DPoP-Nonce for each [NonceScope], including
// nonces from successful responses and retries. When a server rejects a
// request with "use_dpop_nonce" (RFC 9449 §§8–9), Transport retries once
// with the new nonce, provided the request body can be replayed.
// [http.Request.GetBody] is set automatically for many
// requests built by [http.NewRequest] from in-memory bodies.
//
// A Transport is safe for concurrent use. The zero value is not usable;
// Signer is required.
type Transport struct {
	// Signer mints the proofs.
	Signer *dpop.Signer
	// Base performs the requests; nil means [http.DefaultTransport].
	Base http.RoundTripper
	// AccessToken, when set, returns the DPoP-bound access token for a
	// request. Transport sends it as "Authorization: DPoP <token>" and
	// binds the proof to it with "ath". The callback must select a token
	// only for a trusted destination. With this callback configured,
	// Transport refuses cross-origin redirects before looking up a token.
	AccessToken func(*http.Request) (string, error)

	// Nonces optionally supplies a concurrency-safe client nonce store.
	// The default remembers up to 64 server scopes per transport. Nonces
	// longer than 4096 bytes or outside the RFC 9449 syntax are ignored.
	Nonces NonceStore

	local memoryNonces
}

func origin(r *http.Request) (string, error) {
	if r == nil || r.URL == nil {
		return "", fmt.Errorf("dpophttp: missing request URL")
	}
	u := *r.URL
	u.Path, u.RawPath, u.RawQuery, u.Fragment = "", "", "", ""
	normalized, err := dpop.TargetURI(u.String())
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(normalized, "/"), nil
}

// RoundTrip implements [http.RoundTripper]. The base transport owns each
// body it receives. GetBody is called only for a replay.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	var sentBody bool
	defer func() {
		if !sentBody && req != nil && req.Body != nil {
			req.Body.Close()
		}
	}()
	if t.Signer == nil {
		return nil, fmt.Errorf("dpophttp: Transport has no Signer")
	}
	target, err := origin(req)
	if err != nil {
		return nil, err
	}
	var token string
	if t.AccessToken != nil {
		if req.Response != nil {
			previous, err := origin(req.Response.Request)
			if err != nil || previous != target {
				return nil, fmt.Errorf("dpophttp: refusing cross-origin redirect")
			}
		}
		token, err = t.AccessToken(req)
		if err != nil {
			return nil, fmt.Errorf("dpophttp: access token: %w", err)
		}
		if token != "" && !httpauth.Token68(token) {
			return nil, fmt.Errorf("dpophttp: invalid access token syntax")
		}
	}
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	store := t.Nonces
	if store == nil {
		store = &t.local
	}
	scope := NonceScope{Origin: target, ResourceServer: token != ""}
	nonce := store.Nonce(req.Context(), scope)
	if !validNonce(nonce) {
		nonce = ""
	}

	hasBody := req.Body != nil && req.Body != http.NoBody
	replayable := !hasBody || req.GetBody != nil
	for attempt := 0; ; attempt++ {
		proof, err := ProofForRequest(t.Signer, req, dpop.ProofOptions{AccessToken: token, Nonce: nonce})
		if err != nil {
			return nil, err
		}
		out := req.Clone(req.Context())
		if attempt > 0 && hasBody {
			out.Body, err = req.GetBody()
			if err != nil {
				return nil, fmt.Errorf("dpophttp: replay request body: %w", err)
			}
		}
		if out.Header == nil {
			out.Header = make(http.Header)
		}
		out.Header.Set(dpop.HeaderName, proof)
		if token != "" {
			out.Header.Set("Authorization", dpop.AuthorizationScheme+" "+token)
		}
		sentBody = true
		resp, err := base.RoundTrip(out)
		if err != nil {
			return nil, err
		}
		next := remember(req.Context(), store, scope, resp)
		// Compare against this proof, even if another request already
		// recorded the same challenge in the shared store.
		if attempt != 0 || next == "" || next == nonce || !replayable || !asksForNonce(resp) {
			return resp, nil
		}
		if resp.Body != nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
		}
		nonce = next
	}
}
