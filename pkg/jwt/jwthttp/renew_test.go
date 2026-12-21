package jwthttp_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/jwt/jwthttp"
)

func ExampleTokenCache_Transport() {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, err := jwthttp.BearerToken(r)
		if err != nil || token != "current" {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	// Model a provider rotating a refresh token after a successful exchange.
	// A real provider persists its replacement before returning the access token.
	refreshToken := "initial"
	cache := &jwthttp.TokenCache{Refresh: func(ctx context.Context) (string, time.Time, error) {
		expiry := time.Now().Add(time.Hour)
		if refreshToken == "initial" {
			refreshToken = "rotated"
			return "revoked", expiry, nil
		}
		return "current", expiry, nil
	}}
	client := &http.Client{Transport: cache.Transport(server.Listener.Addr().String(), server.Client().Transport)}
	for range 2 {
		resp, err := client.Get(server.URL)
		if err != nil {
			panic(err)
		}
		resp.Body.Close()
		fmt.Println(resp.StatusCode)
	}
	// Output:
	// 401
	// 204
}

func TestCacheChallenges(t *testing.T) {
	const invalid = `Bearer error="invalid_token"`
	for _, tc := range []struct {
		name    string
		status  int
		fields  []string
		refresh bool
	}{
		{"invalid", 401, []string{invalid}, true},
		{"multiple", 401, []string{`Basic realm="api"`, `bEaReR realm="a,b", ERROR=invalid_token`}, true},
		{"bare", 401, nil, false},
		{"forbidden", 403, []string{invalid}, false},
		{"unavailable", 503, []string{invalid}, false},
		{"scope", 401, []string{`Bearer error="insufficient_scope"`}, false},
		{"other scheme", 401, []string{`Bearer realm="x", DPoP error=invalid_token`}, false},
		{"quoted", 401, []string{`Basic realm="x, Bearer error=invalid_token"`}, false},
		{"duplicate", 401, []string{`Bearer error=invalid_token,error=other`}, false},
		{"unterminated", 401, []string{`Bearer error="invalid_token`}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exchanges, requests := 0, 0
			cache := &jwthttp.TokenCache{Refresh: func(context.Context) (string, time.Time, error) {
				exchanges++
				return fmt.Sprint(exchanges), time.Now().Add(time.Hour), nil
			}}
			base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				requests++
				defer r.Body.Close()
				h := make(http.Header)
				for _, field := range tc.fields {
					h.Add("WWW-Authenticate", field)
				}
				return &http.Response{StatusCode: tc.status, Header: h, Body: io.NopCloser(strings.NewReader("original"))}, nil
			})
			client := &http.Client{Transport: cache.Transport("api.example", base)}
			resp, err := client.Post("https://api.example", "text/plain", strings.NewReader("order"))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "original" || resp.StatusCode != tc.status || requests != 1 || exchanges != 1 {
				t.Fatal("response changed or request replayed")
			}
			want := "1"
			if tc.refresh {
				want = "2"
			}
			if got, err := cache.Token(t.Context()); err != nil || got != want {
				t.Fatalf("token=%q err=%v want=%q", got, err, want)
			}
		})
	}
}

func TestLateRejection(t *testing.T) {
	exchanges := 0
	cache := &jwthttp.TokenCache{Refresh: func(context.Context) (string, time.Time, error) {
		exchanges++
		// A provider may issue the same token twice.
		return "same", time.Now().Add(time.Hour), nil
	}}
	started, release := make(chan struct{}), make(chan struct{})
	client := &http.Client{Transport: cache.Transport("api.example", roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/slow" {
			close(started)
			<-release
		}
		h := make(http.Header)
		h.Set("WWW-Authenticate", `Bearer error=invalid_token`)
		return &http.Response{StatusCode: http.StatusUnauthorized, Header: h, Body: http.NoBody}, nil
	}))}
	request := func(path string) {
		resp, err := client.Get("https://api.example/" + path)
		if err != nil {
			t.Error(err)
			return
		}
		resp.Body.Close()
	}
	done := make(chan struct{})
	go func() { defer close(done); request("slow") }()
	<-started
	request("fast")
	_, err := cache.Token(t.Context())
	close(release)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Token(t.Context()); err != nil || exchanges != 2 {
		t.Fatalf("refreshes=%d err=%v", exchanges, err)
	}
}

// Model a shared cache under load. Every 256th lookup per worker receives
// an invalid_token challenge. A provider may reissue the same token.
func BenchmarkTokenCacheRotation(b *testing.B) {
	cache := &jwthttp.TokenCache{Refresh: func(context.Context) (string, time.Time, error) {
		return "access-token", time.Now().Add(time.Hour), nil
	}}
	challenge := http.Header{"Www-Authenticate": {`Bearer error="invalid_token"`}}
	tr := cache.Transport("api.example", roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusUnauthorized, Header: challenge, Body: http.NoBody}, nil
	}))
	ctx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example", nil)
		if err != nil {
			b.Error(err)
			return
		}
		for i := 1; pb.Next(); i++ {
			if i%256 == 0 {
				resp, err := tr.RoundTrip(req)
				if err != nil {
					b.Error(err)
					return
				}
				resp.Body.Close()
			} else if token, err := cache.Token(ctx); err != nil || token != "access-token" {
				b.Errorf("lookup failed: %v", err)
				return
			}
		}
	})
}
