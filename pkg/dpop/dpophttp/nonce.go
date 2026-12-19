package dpophttp

import (
	"context"
	"net/http"
	"strings"
	"sync"

	"github.com/picatz/jose/pkg/dpop"
)

// NonceScope identifies a server for DPoP nonce reuse (RFC 9449 §9).
// Use separate transports or stores for issuers or tenants sharing an origin.
type NonceScope struct {
	// Origin is the normalized scheme and authority, without a trailing slash.
	Origin string
	// ResourceServer is true when Transport binds a proof to an access token.
	// Authorization server nonces stay separate even on the same origin.
	ResourceServer bool
}

// NonceStore remembers challenges for a client. Implementations must be
// safe for concurrent use. A cache miss returns the empty string. Nonces
// are hints, so a store may drop entries and the server can challenge again.
//
// A NonceStore does not detect replays. Servers use [dpop.ReplayCache].
type NonceStore interface {
	Nonce(ctx context.Context, scope NonceScope) string
	SetNonce(ctx context.Context, scope NonceScope, nonce string)
}

// Bound both the number of servers and the size of each cached challenge.
// A server can supply another nonce after eviction (RFC 9449 §8.2).
const (
	maxScopes     = 64
	maxNonceBytes = 4096
)

type memoryNonces struct {
	mu      sync.Mutex
	entries map[NonceScope]string
}

func (m *memoryNonces) Nonce(_ context.Context, scope NonceScope) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.entries[scope]
}

func (m *memoryNonces) SetNonce(_ context.Context, scope NonceScope, nonce string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries == nil {
		m.entries = make(map[NonceScope]string)
	}
	if _, ok := m.entries[scope]; !ok && len(m.entries) >= maxScopes {
		for old := range m.entries {
			delete(m.entries, old)
			break
		}
	}
	m.entries[scope] = nonce
}

// RFC 9449 §8.1 uses 1*NQCHAR (RFC 6749 Appendix A.4).
func validNonce(s string) bool {
	if s == "" || len(s) > maxNonceBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' || s[i] == '"' || s[i] == '\\' {
			return false
		}
	}
	return true
}

func remember(ctx context.Context, store NonceStore, scope NonceScope, resp *http.Response) string {
	values := resp.Header.Values(dpop.NonceHeaderName)
	if len(values) != 1 || !validNonce(values[0]) {
		return ""
	}
	// Avoid retaining a response header buffer in a long-lived store.
	store.SetNonce(ctx, scope, strings.Clone(values[0]))
	return values[0]
}
