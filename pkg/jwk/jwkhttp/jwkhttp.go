package jwkhttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwt"
)

// maxSetSize bounds the JWK Set response read. Published sets are a few
// kilobytes; the bound keeps a hostile or broken endpoint from exhausting
// memory.
const maxSetSize = 1 << 20

// fetchTimeout bounds a single fetch, whatever the caller's client allows.
const fetchTimeout = 15 * time.Second

// Bounds and defaults for the [Keys] timing fields.
const (
	DefaultTTL             = time.Hour
	MinTTL                 = time.Minute
	MaxTTL                 = 24 * time.Hour
	DefaultRefetchInterval = time.Minute
	MinRefetchInterval     = 5 * time.Second
	MaxRefetchInterval     = time.Hour
	DefaultMaxStale        = 24 * time.Hour
	MaxMaxStale            = 7 * 24 * time.Hour
)

var (
	// ErrURLChanged reports reuse of a key source for a different URL.
	ErrURLChanged = errors.New("jwkhttp: key set URL changed after first use")
	// ErrStale reports that the last successful set is too old to serve.
	ErrStale = errors.New("jwkhttp: cached key set expired")
	// ErrInsecureURL reports a JWK Set URL that is not https, or http to a
	// host other than a loopback address.
	ErrInsecureURL = errors.New("jwkhttp: URL must be https, or http to a loopback host")
	// ErrFetch reports a JWK Set that could not be retrieved: a transport
	// error, a status other than 200, or a body over 1 MiB.
	ErrFetch = errors.New("jwkhttp: fetching key set failed")
)

// checkURL accepts https URLs, and http URLs whose host is localhost or a
// loopback IP (for tests and local development).
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: %q", ErrInsecureURL, raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("%w: %q", ErrInsecureURL, raw)
}

// FetchSet fetches and parses the JWK Set at rawURL once, with no caching.
// The URL must be https, or http to a loopback host; redirects are held to
// the same rule. A nil client means [http.DefaultClient]. The response is
// limited to 1 MiB, and the set is parsed with [jwk.ParseSet] and checked
// with [jwk.Set.Validate].
func FetchSet(ctx context.Context, rawURL string, client *http.Client) (*jwk.Set, error) {
	set, _, err := fetchSet(ctx, rawURL, client, "")
	return set, err
}

// entityTag accepts one entity-tag (RFC 9110 §8.8.3). A wildcard or
// list could validate a different representation.
func entityTag(h http.Header) string {
	values := h.Values("ETag")
	if len(values) != 1 {
		return ""
	}
	tag := strings.TrimPrefix(values[0], "W/")
	if len(tag) < 2 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return ""
	}
	for i := 1; i < len(tag)-1; i++ {
		if c := tag[i]; c < '!' || c == '"' || c == 0x7f {
			return ""
		}
	}
	return values[0]
}

// A nil set with no error means the issuer confirmed the previous tag.
func fetchSet(ctx context.Context, rawURL string, client *http.Client, previousTag string) (*jwk.Set, string, error) {
	if err := checkURL(rawURL); err != nil {
		return nil, "", err
	}
	if client == nil {
		client = http.DefaultClient
	}
	// Copy so the caller's client keeps its redirect policy.
	c := *client
	previous := c.CheckRedirect
	// Plain http (to loopback) is only followed when the configured URL is
	// itself http; a redirect from https must stay https.
	startedHTTP := strings.HasPrefix(strings.ToLower(rawURL), "http:")
	redirected := false
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// A validator belongs only to the configured resource.
		req.Header.Del("If-None-Match")
		redirected = true
		if err := checkURL(req.URL.String()); err != nil {
			return err
		}
		if req.URL.Scheme == "http" && !startedHTTP {
			return fmt.Errorf("%w: redirect from https to %q", ErrInsecureURL, req.URL.String())
		}
		if previous != nil {
			return previous(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrFetch, err)
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	if previousTag != "" {
		req.Header.Set("If-None-Match", previousTag)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrFetch, err)
	}
	defer resp.Body.Close()
	var tag string
	if !redirected {
		tag = entityTag(resp.Header)
	}
	if resp.StatusCode == http.StatusNotModified && tag != "" && tag == previousTag {
		return nil, tag, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("%w: %s", ErrFetch, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSetSize+1))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrFetch, err)
	}
	if len(body) > maxSetSize {
		return nil, "", fmt.Errorf("%w: response is larger than %d bytes", ErrFetch, maxSetSize)
	}
	set, err := jwk.ParseSet(body)
	if err != nil {
		return nil, "", err
	}
	if err := set.Validate(); err != nil {
		return nil, "", err
	}
	return set, tag, nil
}

// Keys is a [jwt.KeySource] backed by a JWK Set at a URL, such as an OpenID
// Connect provider's jwks_uri:
//
//	verifier := jwt.Verifier{
//		Keys:     &jwkhttp.Keys{URL: "https://issuer.example/jwks"},
//		Issuer:   "https://issuer.example",
//		Audience: "my-api",
//	}
//
// The set is fetched lazily on first use and cached for TTL. A token naming
// a "kid" the cached set lacks triggers one refetch, at most once per
// RefetchInterval, so rotated keys are picked up quickly while a flood of
// tokens with made-up kids cannot hammer the issuer. Concurrent callers
// share one fetch. Direct responses with an ETag are revalidated using
// If-None-Match. A matching 304 renews the cached set without reparsing.
// During rotation, callers waiting for the same new kid
// share the result. Other lookups can still use the cache without waiting.
// If a refresh fails, the last good set keeps being served
// until it is MaxStale past its TTL. The fetched keys go through
// [jwt.KeysFromSet], so a set holding private or symmetric keys is refused.
//
// The response is limited to 1 MiB, the URL must be https (or http to a
// loopback host), and redirects are held to the same rule. A Keys must not
// be copied or reconfigured after first use. The zero value of every field except URL
// selects a safe default.
type Keys struct {
	// URL is the JWK Set location, configured by you and never taken from
	// a token. Use a separate Keys for each URL.
	URL string
	// Client performs the fetch; nil means [http.DefaultClient]. Each
	// fetch is also bounded to 15 seconds.
	Client *http.Client
	// TTL is how long a fetched set is used before it is refreshed. Zero
	// means [DefaultTTL]; values are clamped to [MinTTL, MaxTTL].
	TTL time.Duration
	// RefetchInterval is the shortest time between fetches, so it bounds
	// the refetch an unknown "kid" can trigger and the retry rate after a
	// failure. Zero means [DefaultRefetchInterval]; values are clamped to
	// [MinRefetchInterval, MaxRefetchInterval].
	RefetchInterval time.Duration
	// MaxStale is how long past its TTL the last good set is still served
	// when refreshing fails. Zero means [DefaultMaxStale]; values are
	// clamped to [0, MaxMaxStale] (negative disables stale serving).
	MaxStale time.Duration

	mu         sync.Mutex
	checkedURL string // first URL that passed checkURL
	etag       string // validator for the last accepted set
	keys       jwt.Keys
	byID       map[string]int // immutable index into keys
	fetched    time.Time      // last successful fetch
	attempted  time.Time      // last attempt, successful or not
	lastErr    error
	inflight   *fetch
	now        func() time.Time // for tests
}

type fetch struct {
	etag   string
	kid    string // missing kid that triggered the fetch, if any
	done   chan struct{}
	cancel context.CancelFunc
}

var _ jwt.KeySource = (*Keys)(nil)

// CacheStatus describes a [Keys] cache without exposing key material.
// Times are zero until the corresponding fetch has occurred.
type CacheStatus struct {
	LastAttempt time.Time // Start of the most recent fetch.
	LastSuccess time.Time // Start of the most recent successful fetch.
	LastError   error     // Result of the last completed fetch, nil on success.
	Refreshing  bool      // A fetch is in progress.
}

// Status returns a snapshot without starting or waiting for a fetch.
// LastError records refresh failures even while cached keys remain usable.
func (k *Keys) Status() CacheStatus {
	k.mu.Lock()
	defer k.mu.Unlock()
	return CacheStatus{LastAttempt: k.attempted, LastSuccess: k.fetched, LastError: k.lastErr, Refreshing: k.inflight != nil}
}

// Invalidate discards the cached set and resets [Keys.Status]. It cancels
// any pending fetch and discards its result. Waiting callers and the next
// lookup share a new fetch, even within RefetchInterval. If that fetch
// fails, no stale keys are available.
//
// Call Invalidate only on a trusted notification, never on a token error.
// It affects this process only. It cannot recall keys already returned or
// prevent an upstream cache from serving a retired key again.
func (k *Keys) Invalidate() {
	k.mu.Lock()
	old := k.inflight
	k.inflight = nil
	k.etag = ""
	k.keys, k.byID = nil, nil
	k.fetched = time.Time{}
	k.attempted = time.Time{}
	k.lastErr = nil
	k.mu.Unlock()
	if old != nil {
		old.cancel()
		close(old.done)
	}
}

func clamp(d, def, lo, hi time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return min(max(d, lo), hi)
}

// Keys implements [jwt.KeySource]. It returns the keys whose "kid" matches
// kid (or all keys when kid is empty), fetching or refreshing the set as
// described on [Keys]. A caller can cancel its wait without canceling the
// shared fetch. [ErrStale] reports an expired set outside the stale window.
// The error also wraps the last refresh failure, if any. After a failed
// refresh, a named key with no cached candidates returns the refresh
// error until the next successful fetch. Cached matches remain usable
// within the configured stale window.
func (k *Keys) Keys(ctx context.Context, kid string) ([]jwt.Key, error) {
	ttl := clamp(k.TTL, DefaultTTL, MinTTL, MaxTTL)
	interval := clamp(k.RefetchInterval, DefaultRefetchInterval, MinRefetchInterval, MaxRefetchInterval)
	maxStale := k.MaxStale
	switch {
	case maxStale == 0:
		maxStale = DefaultMaxStale
	case maxStale < 0:
		maxStale = 0
	default:
		maxStale = min(maxStale, MaxMaxStale)
	}

	// The mutex is never held across network I/O. A fetch runs in its own
	// goroutine on a context detached from any caller; callers that have a
	// usable cached set return it, the rest wait (honouring their ctx).
	waited := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("jwkhttp: key lookup: %w", err)
		}
		k.mu.Lock()
		// Avoid parsing the configured URL on every cache hit. FetchSet
		// still validates each request and redirect independently.
		if k.checkedURL == "" || k.checkedURL != k.URL {
			if err := checkURL(k.URL); err != nil {
				k.mu.Unlock()
				return nil, err
			}
			if k.checkedURL != "" {
				k.mu.Unlock()
				return nil, ErrURLChanged
			}
			k.checkedURL = k.URL
		}
		now := k.clock()
		have := k.keys != nil
		age := now.Sub(k.fetched)
		usable := have && age < ttl+maxStale
		var wait chan struct{}
		if k.inflight != nil {
			if !usable || kid != "" && kid == k.inflight.kid {
				wait = k.inflight.done
			}
		} else if k.attempted.IsZero() || !waited && now.Sub(k.attempted) >= interval {
			missing := have && kid != "" && !k.hasKey(kid)
			if !have || age >= ttl || missing {
				shared, cancel := context.WithCancel(context.WithoutCancel(ctx))
				f := &fetch{etag: k.etag, done: make(chan struct{}), cancel: cancel}
				if missing {
					f.kid = kid
				}
				wait, k.inflight = f.done, f
				k.attempted = now
				go k.refresh(shared, now, f)
			}
		}
		if wait != nil {
			k.mu.Unlock()
			select {
			case <-wait:
				waited = true
				continue
			case <-ctx.Done():
				return nil, fmt.Errorf("jwkhttp: waiting for key set: %w", ctx.Err())
			}
		}
		keys, byID, lastErr := k.keys, k.byID, k.lastErr
		k.mu.Unlock()

		if !have {
			if lastErr == nil {
				lastErr = ErrFetch
			}
			return nil, lastErr
		}
		if !usable {
			if lastErr == nil {
				return nil, ErrStale
			}
			return nil, fmt.Errorf("%w: %w", ErrStale, lastErr)
		}
		if byID != nil && kid != "" {
			if i, ok := byID[kid]; ok {
				return []jwt.Key{keys[i]}, nil
			}
			return nil, lastErr
		}
		matches, err := keys.Keys(ctx, kid)
		if err == nil && kid != "" && len(matches) == 0 {
			// A failed refresh cannot confirm a key's absence.
			return nil, lastErr
		}
		return matches, err
	}
}

func (k *Keys) clock() time.Time {
	if k.now != nil {
		return k.now()
	}
	return time.Now()
}

func (k *Keys) hasKey(kid string) bool {
	if k.byID != nil {
		_, ok := k.byID[kid]
		return ok
	}
	return slices.ContainsFunc(k.keys, func(key jwt.Key) bool { return key.ID == kid })
}

// FetchSet rejects duplicate IDs. Small sets and keys without IDs use
// the ordinary scan because an unnamed key matches every requested ID.
func indexKeys(keys jwt.Keys) map[string]int {
	if len(keys) <= 8 {
		return nil
	}
	index := make(map[string]int, len(keys))
	for i, k := range keys {
		if k.ID == "" {
			return nil
		}
		index[k.ID] = i
	}
	return index
}

// refresh fetches the set without holding mu and, on success, replaces the
// cache. On failure the previous keys stay.
func (k *Keys) refresh(ctx context.Context, now time.Time, f *fetch) {
	defer f.cancel()
	set, tag, err := fetchSet(ctx, k.URL, k.Client, f.etag)
	var keys jwt.Keys
	if err == nil && set != nil {
		if keys, err = jwt.KeysFromSet(set); err == nil && keys == nil {
			keys = jwt.Keys{}
		}
	}
	byID := indexKeys(keys)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.inflight != f {
		// Invalidate owns the wakeup, even if the transport ignored cancellation.
		return
	}
	if err == nil {
		if set != nil {
			k.keys, k.byID, k.etag = keys, byID, tag
		}
		k.fetched, k.lastErr = now, nil
	} else {
		k.lastErr = err
	}
	k.inflight = nil
	close(f.done)
}
