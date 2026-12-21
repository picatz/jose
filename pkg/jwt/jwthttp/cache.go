package jwthttp

import (
	"cmp"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/picatz/jose/internal/httpauth"
)

// TokenCache reuses an access token for one identity, audience and scope.
// Never share a cache across users. Configure it before use and do not
// copy it after first use. Token is safe for concurrent use.
//
// Use Token as [Transport.Token]. If a provider already caches tokens,
// pass its lookup function directly to Transport instead.
type TokenCache struct {
	// Refresh returns a new access token and its expiry from a trusted
	// source. It must honor its context. Keep any refresh credentials
	// inside the provider and use a separate client for token exchanges.
	Refresh func(context.Context) (token string, expiry time.Time, err error)
	// RefreshBefore is the minimum remaining lifetime required for use.
	// Zero allows reuse until expiry.
	RefreshBefore time.Duration
	// Timeout bounds the shared refresh context. Zero means 30 seconds.
	Timeout time.Duration

	cached atomic.Pointer[refresh] // immutable once published

	mu      sync.Mutex
	pending *refresh
}

type refresh struct {
	done   chan struct{}
	token  string
	expiry time.Time
	err    error
}

// Token returns a cached access token or waits for a single shared refresh.
// Canceling ctx stops this caller's wait. Refresh uses a separate context
// without caller values or deadlines. Failures are shared with current
// waiters only. No expired token is returned on failure.
func (c *TokenCache) Token(ctx context.Context) (string, error) {
	token, _, err := c.TokenWithExpiry(ctx)
	return token, err
}

// TokenWithExpiry is like [TokenCache.Token] and also returns the provider's
// expiry for that token. Use it to bound a long-lived call. The expiry is
// unchanged by RefreshBefore. A server may reject a token earlier.
func (c *TokenCache) TokenWithExpiry(ctx context.Context) (string, time.Time, error) {
	f, err := c.lookup(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	return f.token, f.expiry, nil
}

func (c *TokenCache) fresh() *refresh {
	if f := c.cached.Load(); f != nil && time.Until(f.expiry) > c.RefreshBefore {
		return f
	}
	return nil
}

func (c *TokenCache) lookup(ctx context.Context) (*refresh, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.Refresh == nil || c.RefreshBefore < 0 || c.Timeout < 0 {
		return nil, errors.New("jwthttp: invalid token cache configuration")
	}
	if cached := c.fresh(); cached != nil {
		return cached, nil
	}
	c.mu.Lock()
	// A refresh may have completed while we waited for the lock.
	if cached := c.fresh(); cached != nil {
		c.mu.Unlock()
		return cached, nil
	}
	f := c.pending
	if f == nil {
		f = &refresh{done: make(chan struct{})}
		c.cached.Store(nil)
		c.pending = f
		go c.refresh(f)
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-f.done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if f.err != nil {
			return nil, f.err
		}
		if time.Until(f.expiry) <= c.RefreshBefore {
			return nil, errors.New("jwthttp: insufficient access token lifetime")
		}
		return f, nil
	}
}

func (c *TokenCache) refresh(f *refresh) {
	ctx, cancel := context.WithTimeout(context.Background(), cmp.Or(c.Timeout, 30*time.Second))
	defer cancel()
	f.token, f.expiry, f.err = c.Refresh(ctx)
	if f.err == nil {
		f.err = ctx.Err()
	}
	if f.err == nil && !httpauth.Token68(f.token) {
		f.err = errors.New("jwthttp: invalid access token syntax")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if f.err == nil && time.Until(f.expiry) > c.RefreshBefore {
		c.cached.Store(f)
	}
	c.pending = nil
	close(f.done)
}
