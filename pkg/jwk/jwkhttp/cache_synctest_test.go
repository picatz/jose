//go:build go1.25

package jwkhttp_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/picatz/jose/pkg/jwk/jwkhttp"
)

type fetchFunc func(*http.Request) (*http.Response, error)

func (f fetchFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func keyResponse() *http.Response {
	const body = `{"keys":[{"kid":"one","kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
}

// A short caller deadline must not cancel another waiter's shared fetch.
func TestSharedFetchDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		transport := fetchFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(2 * time.Second):
				return keyResponse(), nil
			}
		})
		source := &jwkhttp.Keys{
			URL:    "https://issuer.example/keys",
			Client: &http.Client{Transport: transport},
		}
		lookup := func(ctx context.Context) <-chan error {
			result := make(chan error, 1)
			go func() {
				keys, err := source.Keys(ctx, "one")
				if err == nil && (len(keys) != 1 || keys[0].ID != "one") {
					t.Errorf("unexpected keys: %v", keys)
				}
				result <- err
			}()
			return result
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		first := lookup(ctx)
		synctest.Wait()
		second := lookup(t.Context())
		synctest.Wait()
		if err := <-first; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("first waiter: %v", err)
		}
		if err := <-second; err != nil {
			t.Fatalf("second waiter: %v", err)
		}
		if calls != 1 {
			t.Fatalf("got %d fetches, want 1", calls)
		}
	})
}

// Stale serving stops at TTL + MaxStale even during a refresh failure.
func TestStaleBoundaryAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		transport := fetchFunc(func(*http.Request) (*http.Response, error) {
			calls++
			if calls == 2 || calls == 3 {
				return nil, errors.New("offline")
			}
			return keyResponse(), nil
		})
		source := &jwkhttp.Keys{
			URL:      "https://issuer.example/keys",
			TTL:      time.Minute,
			MaxStale: time.Minute,
			Client:   &http.Client{Transport: transport},
		}
		check := func(wantCalls int, wantErr error) {
			t.Helper()
			keys, err := source.Keys(t.Context(), "one")
			if !errors.Is(err, wantErr) || calls != wantCalls || (len(keys) == 1) != (wantErr == nil) {
				t.Fatalf("calls=%d keys=%d error=%v, want %d calls and %v", calls, len(keys), err, wantCalls, wantErr)
			}
		}
		check(1, nil)
		time.Sleep(time.Minute)
		check(2, nil)
		time.Sleep(time.Minute - time.Nanosecond)
		check(2, nil)
		time.Sleep(time.Nanosecond)
		check(3, jwkhttp.ErrFetch)
		time.Sleep(time.Minute)
		check(4, nil)
	})
}
