package dpophttp_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/picatz/jose/pkg/dpop"
	"github.com/picatz/jose/pkg/dpop/dpophttp"
	"github.com/picatz/jose/pkg/josetest"
	"github.com/picatz/jose/pkg/jwa"
)

func testTransport(t *testing.T) *dpophttp.Transport {
	t.Helper()
	signer, err := dpop.NewSigner(josetest.Key(t, jwa.ES256))
	if err != nil {
		t.Fatal(err)
	}
	return &dpophttp.Transport{Signer: signer}
}

type nonceStore struct{ values sync.Map }

func (s *nonceStore) Nonce(_ context.Context, k dpophttp.NonceScope) string {
	value, _ := s.values.Load(k)
	nonce, _ := value.(string)
	return nonce
}
func (s *nonceStore) SetNonce(_ context.Context, k dpophttp.NonceScope, v string) {
	s.values.Store(k, v)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error { b.closed = true; return nil }

func TestTransportNonceScopeAndRotation(t *testing.T) {
	tr := testTransport(t)
	store := new(nonceStore)
	tr.Nonces = store
	tr.AccessToken = func(r *http.Request) (string, error) {
		if r.URL.Path == "/resource" {
			return "access", nil
		}
		return "", nil
	}
	var calls int
	var replayed int
	verifier := dpop.Verifier{Replay: dpop.NewMemoryReplayCache(10, nil)}
	tr.Base = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		body, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(body) != "payload" {
			t.Fatalf("body %q: %v", body, err)
		}
		proof, err := dpophttp.FromRequest(r)
		if err != nil {
			t.Fatal(err)
		}
		token := ""
		if r.URL.Path == "/resource" {
			token = "access"
		}
		p, err := verifier.Verify(r.Context(), proof, dpop.Request{URI: r.URL.String(), Method: r.Method, Thumbprint: tr.Signer.Thumbprint(), AccessToken: token})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"", "first", "next", "", ""}[calls-1]
		if p.Nonce != want {
			t.Errorf("call %d nonce %q, want %q", calls, p.Nonce, want)
		}
		resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
		switch calls {
		case 1:
			resp.StatusCode = http.StatusBadRequest
			resp.Body = io.NopCloser(strings.NewReader(`{"error":"use_dpop_nonce"}`))
			resp.Header.Set(dpop.NonceHeaderName, "first")
			// Another in-flight request already received the same challenge.
			store.SetNonce(r.Context(), dpophttp.NonceScope{Origin: "https://as.example"}, "first")
		case 2:
			resp.Header.Set(dpop.NonceHeaderName, "next")
		}
		return resp, nil
	})
	for _, url := range []string{"https://AS.example:443/token", "https://as.example/token", "https://as.example/resource", "https://other.example/token"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		body := &trackedBody{Reader: strings.NewReader("payload")}
		req.Body = body
		req.GetBody = func() (io.ReadCloser, error) { replayed++; return io.NopCloser(strings.NewReader("payload")), nil }
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if !body.closed || resp.StatusCode != http.StatusOK || req.Header.Get(dpop.HeaderName) != "" {
			t.Fatal("wrong body ownership, result or request mutation")
		}
	}
	if calls != 5 || replayed != 1 {
		t.Fatalf("calls %d, replays %d", calls, replayed)
	}
}

func TestTransportCrossOriginRedirect(t *testing.T) {
	tr := testTransport(t)
	var lookups, hits atomic.Int32
	tr.AccessToken = func(*http.Request) (string, error) { lookups.Add(1); return "bound", nil }
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer origin.Close()
	client := http.Client{Transport: tr}
	resp, err := client.Get(origin.URL)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || lookups.Load() != 1 || hits.Load() != 0 {
		t.Fatalf("redirect: %v, lookups %d, hits %d", err, lookups.Load(), hits.Load())
	}
}

func TestTransportNonReplayable(t *testing.T) {
	tr := testTransport(t)
	calls := 0
	tr.Base = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		r.Body.Close()
		h := make(http.Header)
		h.Set(dpop.NonceHeaderName, "challenge")
		return &http.Response{StatusCode: http.StatusBadRequest, Header: h, Body: io.NopCloser(strings.NewReader(`{"error":"use_dpop_nonce"}`))}, nil
	})
	req := httptest.NewRequest(http.MethodPost, "https://as.example/token", strings.NewReader("one shot"))
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if calls != 1 || resp.StatusCode != http.StatusBadRequest {
		t.Fatal("retried one-shot request")
	}
	rejected := errors.New("token unavailable")
	tr.AccessToken = func(*http.Request) (string, error) { return "", rejected }
	body := &trackedBody{Reader: strings.NewReader("payload")}
	req.Body = body
	if _, err := tr.RoundTrip(req); !errors.Is(err, rejected) || !body.closed {
		t.Fatalf("body not closed on error: %v", err)
	}
}

func TestTransportStopsAfterOneRetry(t *testing.T) {
	tr := testTransport(t)
	calls := 0
	tr.Base = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		h := make(http.Header)
		h.Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
		h.Set(dpop.NonceHeaderName, []string{"first", "second"}[calls-1])
		return &http.Response{StatusCode: http.StatusUnauthorized, Header: h, Body: http.NoBody}, nil
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example/data", nil)
	if err != nil {
		t.Fatal(err)
	}
	tr.AccessToken = func(*http.Request) (string, error) { return "bound", nil }
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if calls != 2 || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("calls %d, status %d", calls, resp.StatusCode)
	}
}

func TestProofForRequestDefaultMethod(t *testing.T) {
	signer := testTransport(t).Signer
	req := httptest.NewRequest(http.MethodGet, "https://api.example/items", nil)
	req.Method = "" // The HTTP client sends GET for an empty method.
	proof, err := dpophttp.ProofForRequest(signer, req, dpop.ProofOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "" {
		t.Fatal("ProofForRequest changed the caller's request")
	}
	v := dpop.Verifier{Algorithms: []jwa.Algorithm{jwa.ES256}}
	expected := dpop.Request{Method: http.MethodGet, URI: req.URL.String(), Thumbprint: signer.Thumbprint()}
	if _, err := v.Verify(t.Context(), proof, expected); err != nil {
		t.Fatal(err)
	}
	expected.Method = http.MethodPost
	if _, err := v.Verify(t.Context(), proof, expected); !errors.Is(err, dpop.ErrInvalidProof) {
		t.Fatalf("POST: %v", err)
	}
}
