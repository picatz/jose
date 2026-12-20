package jwthttp_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/picatz/jose/pkg/jwt/jwthttp"
)

func ExampleTransport() {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Check delivery without logging the credential.
		_, err := jwthttp.BearerToken(r)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client := &http.Client{Transport: &jwthttp.Transport{
		Host: server.Listener.Addr().String(),
		Base: server.Client().Transport,
		Token: func(ctx context.Context) (string, error) {
			return "example-access-token", nil
		},
	}}
	resp, err := client.Get(server.URL + "/orders")
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	fmt.Println(resp.StatusCode)
	// Output: 204
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type trackedBody struct {
	*strings.Reader
	closed int
}

func (b *trackedBody) Close() error { b.closed++; return nil }

func TestTransportRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		edit         func(*http.Request)
	}{
		{"plain", "http://api.example", nil},
		{"subdomain", "https://other.api.example", nil},
		{"port", "https://api.example:443", nil},
		{"userinfo", "https://user@api.example", nil},
		{"host", "https://api.example", func(r *http.Request) { r.Host = "other.example" }},
		{"opaque", "https://api.example", func(r *http.Request) { r.URL.Opaque = "//other.example" }},
		{"connect", "https://api.example", func(r *http.Request) { r.Method = http.MethodConnect }},
		{"existing", "https://api.example", func(r *http.Request) { r.Header["authorization"] = []string{"Basic abc"} }},
		{"trailer", "https://api.example", func(r *http.Request) { r.Trailer = http.Header{"Authorization": {"Bearer other"}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &trackedBody{Reader: strings.NewReader("order")}
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tc.target, b)
			if err != nil {
				t.Fatal(err)
			}
			if tc.edit != nil {
				tc.edit(r)
			}
			tr := &jwthttp.Transport{Host: "api.example", Token: func(context.Context) (string, error) { t.Fatal("unexpected token lookup"); return "", nil }}
			if _, err := tr.RoundTrip(r); err == nil || b.closed != 1 {
				t.Fatalf("err=%v closes=%d", err, b.closed)
			}
		})
	}
}

func TestTransportPost(t *testing.T) {
	b := &trackedBody{Reader: strings.NewReader("order")}
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.example/orders", b)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	tr := &jwthttp.Transport{
		Host: "api.example",
		Token: func(ctx context.Context) (string, error) {
			if ctx != r.Context() {
				t.Fatal("wrong context")
			}
			return "token", nil
		},
		Base: roundTripFunc(func(out *http.Request) (*http.Response, error) {
			calls++
			defer out.Body.Close()
			if out == r || out.Header.Get("Authorization") != "Bearer token" {
				t.Fatal("wrong outbound request")
			}
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: http.NoBody}, nil
		}),
	}
	resp, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || calls != 1 || b.closed != 1 || r.Header.Get("Authorization") != "" {
		t.Fatal("unexpected replay, body ownership or header mutation")
	}
}

func TestTransportRedirect(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.invalid/", http.StatusFound)
	}))
	defer s.Close()
	calls := 0
	client := &http.Client{Transport: &jwthttp.Transport{
		Host: s.Listener.Addr().String(), Base: s.Client().Transport,
		Token: func(context.Context) (string, error) { calls++; return "token", nil },
	}}
	if _, err := client.Get(s.URL); !errors.Is(err, jwthttp.ErrDestination) || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestTransportTokenErrors(t *testing.T) {
	failed := errors.New("refresh failed")
	for _, token := range []string{"", "secret\r\nInjected: true", "error", "cancel"} {
		ctx, cancel := context.WithCancel(t.Context())
		b := &trackedBody{Reader: strings.NewReader("order")}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.example", b)
		if err != nil {
			t.Fatal(err)
		}
		tr := &jwthttp.Transport{Host: "api.example", Token: func(context.Context) (string, error) {
			switch token {
			case "error":
				return "", failed
			case "cancel":
				cancel()
			}
			return token, nil
		}, Base: roundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("sent request"); return nil, nil })}
		_, err = tr.RoundTrip(r)
		cancel()
		if err == nil || b.closed != 1 || strings.Contains(err.Error(), "secret") {
			t.Fatalf("err=%v closes=%d", err, b.closed)
		}
		if token == "error" && !errors.Is(err, failed) || token == "cancel" && !errors.Is(err, context.Canceled) {
			t.Fatalf("err=%v closes=%d", err, b.closed)
		}
	}
}
