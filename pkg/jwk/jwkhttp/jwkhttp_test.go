package jwkhttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/jwk"
)

// jwksServer serves a mutable body and counts requests.
type jwksServer struct {
	*httptest.Server
	mu     sync.Mutex
	body   string
	status int
	hits   atomic.Int32
}

func newJWKSServer(t *testing.T, kids ...string) *jwksServer {
	t.Helper()
	s := &jwksServer{status: http.StatusOK}
	s.setKeys(t, kids...)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		s.mu.Lock()
		body, status := s.body, s.status
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *jwksServer) set(body string, status int) {
	s.mu.Lock()
	s.body, s.status = body, status
	s.mu.Unlock()
}

func (s *jwksServer) setKeys(t *testing.T, kids ...string) {
	t.Helper()
	set := jwk.Set{}
	for _, kid := range kids {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		v, err := jwk.PublicValue(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		v[jwk.KeyID] = kid
		v[jwk.Algorithm] = "ES256"
		set.Keys = append(set.Keys, v)
	}
	b, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	s.set(string(b), http.StatusOK)
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newKeys(s *jwksServer) (*Keys, *clock) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	return &Keys{URL: s.URL, Client: s.Client(), now: c.now}, c
}

func TestKeysFetchesLazilyAndCaches(t *testing.T) {
	s := newJWKSServer(t, "a", "b")
	k, c := newKeys(s)
	if s.hits.Load() != 0 {
		t.Fatal("fetched before first use")
	}
	for range 3 {
		keys, err := k.Keys(t.Context(), "a")
		if err != nil || len(keys) != 1 || keys[0].ID != "a" {
			t.Fatalf("Keys(a) = %v, %v", keys, err)
		}
	}
	all, err := k.Keys(t.Context(), "")
	if err != nil || len(all) != 2 {
		t.Fatalf("Keys(\"\") = %v, %v", all, err)
	}
	if got := s.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}

	c.advance(DefaultTTL + time.Second)
	if _, err := k.Keys(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	if got := s.hits.Load(); got != 2 {
		t.Fatalf("hits after TTL = %d, want 2", got)
	}
}

func TestKeysTTLBounds(t *testing.T) {
	s := newJWKSServer(t, "a")
	k, c := newKeys(s)
	k.TTL = time.Nanosecond // clamps to MinTTL
	k.Keys(t.Context(), "a")
	c.advance(MinTTL - time.Second)
	k.Keys(t.Context(), "a")
	if got := s.hits.Load(); got != 1 {
		t.Fatalf("hits before MinTTL = %d, want 1", got)
	}
	k2, c2 := newKeys(s)
	k2.TTL = 1000 * time.Hour // clamps to MaxTTL
	k2.Keys(t.Context(), "a")
	c2.advance(MaxTTL + time.Second)
	k2.Keys(t.Context(), "a")
	if got := s.hits.Load(); got != 3 {
		t.Fatalf("hits = %d, want 3", got)
	}
}

func TestKeysUnknownKidRefetchesOncePerInterval(t *testing.T) {
	s := newJWKSServer(t, "a")
	k, c := newKeys(s)
	if _, err := k.Keys(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}

	// Key rotation: the unknown kid triggers a refetch once the interval passed.
	s.setKeys(t, "a", "b")
	c.advance(DefaultRefetchInterval)
	keys, err := k.Keys(t.Context(), "b")
	if err != nil || len(keys) != 1 || keys[0].ID != "b" {
		t.Fatalf("Keys(b) = %v, %v", keys, err)
	}
	if got := s.hits.Load(); got != 2 {
		t.Fatalf("hits = %d, want 2", got)
	}

	// A made-up kid refetches once, then is throttled.
	c.advance(DefaultRefetchInterval)
	for range 10 {
		keys, err := k.Keys(t.Context(), "nope")
		if err != nil || len(keys) != 0 {
			t.Fatalf("Keys(nope) = %v, %v", keys, err)
		}
	}
	if got := s.hits.Load(); got != 3 {
		t.Fatalf("hits = %d, want 3 (one refetch for the unknown kid)", got)
	}
}

func TestKeysSingleFlight(t *testing.T) {
	s := newJWKSServer(t, "a")
	k := &Keys{URL: s.URL, Client: s.Client()}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if _, err := k.Keys(t.Context(), "a"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := s.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}
}

func TestKeysServesLastGoodSetWhenRefreshFails(t *testing.T) {
	s := newJWKSServer(t, "a")
	k, c := newKeys(s)
	if _, err := k.Keys(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	s.set("oops", http.StatusInternalServerError)

	c.advance(DefaultTTL + time.Second)
	keys, err := k.Keys(t.Context(), "a")
	if err != nil || len(keys) != 1 {
		t.Fatalf("stale Keys = %v, %v", keys, err)
	}
	hits := s.hits.Load()
	// Failed attempts are throttled too.
	for range 5 {
		k.Keys(t.Context(), "a")
	}
	if s.hits.Load() != hits {
		t.Fatalf("hits grew from %d to %d within the interval", hits, s.hits.Load())
	}

	// Recovery.
	s.setKeys(t, "a", "c")
	c.advance(DefaultRefetchInterval)
	keys, err = k.Keys(t.Context(), "c")
	if err != nil || len(keys) != 1 {
		t.Fatalf("recovered Keys(c) = %v, %v", keys, err)
	}

	// Past the maximum staleness the failure surfaces.
	s.set("oops", http.StatusBadGateway)
	c.advance(DefaultTTL + DefaultMaxStale + time.Second)
	if _, err := k.Keys(t.Context(), "a"); !errors.Is(err, ErrFetch) {
		t.Fatalf("Keys past MaxStale error = %v, want ErrFetch", err)
	}
}

func TestKeysBadRefreshKeepsGoodSet(t *testing.T) {
	s := newJWKSServer(t, "a")
	k, c := newKeys(s)
	k.Keys(t.Context(), "a")
	// 200 but a symmetric key: KeysFromSet refuses it.
	s.set(`{"keys":[{"kty":"oct","kid":"x","k":"c2VjcmV0"}]}`, http.StatusOK)
	c.advance(DefaultTTL + time.Second)
	keys, err := k.Keys(t.Context(), "a")
	if err != nil || len(keys) != 1 || keys[0].ID != "a" {
		t.Fatalf("Keys = %v, %v", keys, err)
	}
}

func TestKeysFirstFetchFailure(t *testing.T) {
	s := newJWKSServer(t, "a")
	s.set("", http.StatusServiceUnavailable)
	k, c := newKeys(s)
	if _, err := k.Keys(t.Context(), "a"); !errors.Is(err, ErrFetch) {
		t.Fatalf("error = %v, want ErrFetch", err)
	}
	hits := s.hits.Load()
	if _, err := k.Keys(t.Context(), "a"); !errors.Is(err, ErrFetch) || s.hits.Load() != hits {
		t.Fatalf("retry inside interval: err = %v, hits %d -> %d", err, hits, s.hits.Load())
	}
	s.setKeys(t, "a")
	c.advance(DefaultRefetchInterval)
	if keys, err := k.Keys(t.Context(), "a"); err != nil || len(keys) != 1 {
		t.Fatalf("after recovery: %v, %v", keys, err)
	}
}

func TestKeysCanceledContextDoesNotThrottle(t *testing.T) {
	s := newJWKSServer(t, "a")
	k, _ := newKeys(s)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := k.Keys(ctx, "a"); err == nil {
		t.Fatal("canceled context succeeded")
	}
	if keys, err := k.Keys(t.Context(), "a"); err != nil || len(keys) != 1 {
		t.Fatalf("next call: %v, %v", keys, err)
	}
}

func TestKeysResponseSizeCap(t *testing.T) {
	s := newJWKSServer(t)
	s.set(`{"keys":[],"pad":"`+strings.Repeat("a", maxSetSize)+`"}`, http.StatusOK)
	k, _ := newKeys(s)
	if _, err := k.Keys(t.Context(), ""); !errors.Is(err, ErrFetch) || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("error = %v, want size ErrFetch", err)
	}
}

func TestKeysRefusesInsecureURL(t *testing.T) {
	for _, u := range []string{
		"http://example.com/jwks",
		"http://10.0.0.1/jwks",
		"ftp://example.com/jwks",
		"https://user:pw@example.com/jwks",
		"https:///jwks",
		"",
	} {
		k := &Keys{URL: u}
		if _, err := k.Keys(t.Context(), "a"); !errors.Is(err, ErrInsecureURL) {
			t.Errorf("Keys with URL %q error = %v, want ErrInsecureURL", u, err)
		}
	}
	for _, u := range []string{"https://example.com/jwks", "http://localhost:1/x", "http://127.0.0.1/x", "http://[::1]/x"} {
		if err := checkURL(u); err != nil {
			t.Errorf("checkURL(%q) = %v", u, err)
		}
	}
}

func TestKeysHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer srv.Close()
	// An empty set is refused by Validate.
	k := &Keys{URL: srv.URL, Client: srv.Client()}
	if _, err := k.Keys(t.Context(), ""); !errors.Is(err, jwk.ErrFormat) {
		t.Fatalf("error = %v, want jwk.ErrFormat", err)
	}
	// Without trusting the certificate the fetch fails.
	k = &Keys{URL: srv.URL}
	if _, err := k.Keys(t.Context(), ""); !errors.Is(err, ErrFetch) {
		t.Fatalf("untrusted cert error = %v, want ErrFetch", err)
	}
}

func TestFetchSetRefusesInsecureRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/jwks", http.StatusFound)
	}))
	defer redirect.Close()
	if _, err := FetchSet(t.Context(), redirect.URL, nil); !errors.Is(err, ErrInsecureURL) {
		t.Fatalf("error = %v, want ErrInsecureURL", err)
	}
}

func TestFetchSetRejectsBadSets(t *testing.T) {
	s := newJWKSServer(t)
	for name, body := range map[string]string{
		"duplicate kid":    `{"keys":[{"kty":"oct","kid":"a","k":"AAAA"},{"kty":"oct","kid":"a","k":"AAAA"}]}`,
		"duplicate member": `{"keys":[],"keys":[]}`,
		"not json":         `<html>`,
		"invalid key":      `{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}`,
	} {
		s.set(body, http.StatusOK)
		if _, err := FetchSet(t.Context(), s.URL, s.Client()); err == nil {
			t.Errorf("%s: FetchSet succeeded", name)
		}
	}
	s.set(`{"keys":[{"kty":"oct","kid":"a","k":"AAAA"}]}`, http.StatusOK)
	set, err := FetchSet(t.Context(), s.URL, s.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.Get("a"); !ok {
		t.Fatal("kid a not found")
	}
}

func TestFetchSetRedirectSchemes(t *testing.T) {
	plain := newJWKSServer(t, "a") // http loopback
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	defer tlsSrv.Close()
	// https -> http loopback is refused.
	if _, err := FetchSet(t.Context(), tlsSrv.URL, tlsSrv.Client()); !errors.Is(err, ErrInsecureURL) {
		t.Fatalf("https->http error = %v, want ErrInsecureURL", err)
	}
	// http loopback -> http loopback is allowed.
	hop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	defer hop.Close()
	if set, err := FetchSet(t.Context(), hop.URL, nil); err != nil || len(set.Keys) != 1 {
		t.Fatalf("http->http loopback: %v, %v", set, err)
	}
}

func TestCachedKeysCheckURL(t *testing.T) {
	s := newJWKSServer(t, "one")
	source, _ := newKeys(s)
	if _, err := source.Keys(t.Context(), "one"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"", "http://issuer.example/jwks", "https://user@issuer.example/jwks"} {
		source.URL = raw
		for range 2 {
			if keys, err := source.Keys(t.Context(), "one"); !errors.Is(err, ErrInsecureURL) || len(keys) != 0 {
				t.Fatalf("cached lookup with URL %q = %v, %v", raw, keys, err)
			}
		}
	}
	if hits := s.hits.Load(); hits != 1 {
		t.Fatalf("got %d requests, want 1", hits)
	}
}

func TestCacheURLBinding(t *testing.T) {
	a, b := newJWKSServer(t, "same"), newJWKSServer(t, "same")
	source, _ := newKeys(a)
	if _, err := source.Keys(t.Context(), "same"); err != nil {
		t.Fatal(err)
	}
	source.Invalidate()
	source.URL = b.URL
	if keys, err := source.Keys(t.Context(), "same"); len(keys) != 0 || !errors.Is(err, ErrURLChanged) || b.hits.Load() != 0 {
		t.Fatalf("changed issuer: %v, %v", keys, err)
	}
}

func TestCacheStatusAndStaleErrors(t *testing.T) {
	s := newJWKSServer(t, "a")
	source, c := newKeys(s)
	source.TTL, source.MaxStale, source.RefetchInterval = MinTTL, -1, 2*MinTTL
	if _, err := source.Keys(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	first := source.Status()
	c.advance(MinTTL)
	if keys, err := source.Keys(t.Context(), "a"); len(keys) != 0 || !errors.Is(err, ErrStale) || errors.Is(err, ErrFetch) {
		t.Fatalf("throttled: %v, %v", keys, err)
	}
	s.set("", http.StatusServiceUnavailable)
	c.advance(MinTTL)
	if keys, err := source.Keys(t.Context(), "a"); len(keys) != 0 || !errors.Is(err, ErrStale) || !errors.Is(err, ErrFetch) {
		t.Fatalf("offline: %v, %v", keys, err)
	}
	status := source.Status()
	if !errors.Is(status.LastError, ErrFetch) || !status.LastSuccess.Equal(first.LastSuccess) || !status.LastAttempt.Equal(c.now()) {
		t.Fatalf("offline: %+v", status)
	}
	s.setKeys(t, "b")
	c.advance(2 * MinTTL)
	if keys, err := source.Keys(t.Context(), "b"); err != nil || len(keys) != 1 {
		t.Fatalf("recovery: %v, %v", keys, err)
	}
	if status := source.Status(); status.LastError != nil || !status.LastSuccess.Equal(c.now()) {
		t.Fatalf("recovered: %+v", status)
	}
}

func TestIndexedRotation(t *testing.T) {
	ids := strings.Fields("a b c d e f g h i j k l")
	server := newJWKSServer(t, ids...)
	k, clock := newKeys(server)
	lookup := func(id string, want ...string) {
		t.Helper()
		got, err := k.Keys(t.Context(), id)
		if err != nil || len(got) != len(want) {
			t.Fatalf("lookup %q: %v, %v, want %v", id, got, err, want)
		}
		for i, key := range got {
			if key.ID != want[i] {
				t.Fatalf("lookup %q: key %d = %q, want %q", id, i, key.ID, want[i])
			}
			got[i].ID = "caller mutation"
		}
	}
	lookup("l", "l")
	lookup("l", "l")
	lookup("unknown")
	lookup("", ids...)
	clock.advance(DefaultRefetchInterval)
	lookup("a", "a")
	if n := server.hits.Load(); n != 1 {
		t.Fatalf("cache hit refreshed %d times", n)
	}
	server.setKeys(t, append(ids[1:], "new")...)
	lookup("new", "new")
	lookup("a")
	server.set("", http.StatusServiceUnavailable)
	clock.advance(DefaultTTL)
	lookup("new", "new")
	if got, err := k.Keys(t.Context(), "absent"); len(got) != 0 || !errors.Is(err, ErrFetch) {
		t.Fatalf("indexed miss during outage: %v, %v", got, err)
	}
	server.setKeys(t, "single")
	k.Invalidate()
	lookup("new")
	lookup("single", "single")
}

func TestIndexPreservesUnnamedCandidates(t *testing.T) {
	server := newJWKSServer(t, strings.Fields("a b c d e f g h i j")...)
	set, err := FetchSet(t.Context(), server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	delete(set.Keys[0], jwk.KeyID)
	body, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	server.set(string(body), http.StatusOK)
	k, _ := newKeys(server)
	keys, err := k.Keys(t.Context(), "j")
	if err != nil || len(keys) != 2 || keys[0].ID != "" || keys[1].ID != "j" {
		t.Fatalf("unnamed candidate: %v, %v", keys, err)
	}
}
