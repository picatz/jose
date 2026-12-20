package jwthttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/picatz/jose/internal/httpauth"
)

// ErrDestination means a request is outside the configured HTTPS destination.
var ErrDestination = errors.New("jwthttp: unexpected bearer token destination")

// Transport adds a bearer access token to HTTPS requests for one trusted
// host. Use a dedicated [http.Client]. All paths on that host, including
// same-host redirects, may receive the token. Never supply a refresh token.
//
// Configure Transport before use. Token and Base must support concurrent
// calls. Transport does not retry requests after authentication failures.
type Transport struct {
	// Host is the exact URL host, including any explicit port, e.g.
	// "api.example" or "api.example:8443". Use ASCII (Punycode for IDNs).
	Host string
	// Token returns the current access token, refreshing it if necessary.
	// Use a separate client to contact a token endpoint.
	Token func(context.Context) (string, error)
	// Base defaults to [http.DefaultTransport].
	Base http.RoundTripper
}

// RoundTrip implements [http.RoundTripper]. It rejects unexpected
// destinations and existing credentials before calling Token.
func (t *Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	sent := false
	defer func() {
		if !sent && r != nil && r.Body != nil {
			r.Body.Close()
		}
	}()
	if r == nil || r.URL == nil || !t.accepts(r) {
		return nil, ErrDestination
	}
	for _, h := range []http.Header{r.Header, r.Trailer} {
		for name := range h {
			if strings.EqualFold(name, "Authorization") {
				return nil, errors.New("jwthttp: request already has Authorization")
			}
		}
	}
	if t.Token == nil {
		return nil, errors.New("jwthttp: missing token source")
	}
	ctx := r.Context()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	token, err := t.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("jwthttp: access token: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !httpauth.Token68(token) {
		return nil, errors.New("jwthttp: invalid access token syntax")
	}
	out := r.Clone(ctx)
	if out.Header == nil {
		out.Header = make(http.Header)
	}
	SetBearerToken(out, token)
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	sent = true
	return base.RoundTrip(out)
}

func (t *Transport) accepts(r *http.Request) bool {
	u := r.URL
	if u.Scheme != "https" || u.Opaque != "" || u.User != nil || r.Method == http.MethodConnect || r.RequestURI != "" {
		return false
	}
	if u.Host != t.Host || (r.Host != "" && r.Host != t.Host) {
		return false
	}
	// Reject malformed manually constructed URLs and non-ASCII names
	// before net/http applies its own host normalization.
	if strings.ContainsAny(t.Host, "%@/?#") || strings.ContainsFunc(t.Host, func(r rune) bool { return r > 127 }) {
		return false
	}
	parsed, err := url.Parse("https://" + t.Host)
	return err == nil && parsed.Host == t.Host && parsed.Hostname() != ""
}
