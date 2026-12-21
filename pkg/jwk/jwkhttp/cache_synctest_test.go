package jwkhttp_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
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

// Hold a fetch open until the test releases it or the request is canceled.
func gatedKeys(release <-chan struct{}, calls *atomic.Int32) *jwkhttp.Keys {
	transport := fetchFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		select {
		case <-release:
			return keyResponse(), nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})
	return &jwkhttp.Keys{URL: "https://issuer.example/keys", Client: &http.Client{Transport: transport}}
}

func TestKeysFirstFetchWaitersCoalesce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		source := gatedKeys(release, &calls)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := make(chan error, 1)
		go func() { _, err := source.Keys(ctx, "one"); first <- err }()
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatalf("first waiter: %v", err)
		}

		// Later callers must still join the outstanding fetch.
		const waiters = 16
		results := make(chan error, waiters)
		for range waiters {
			go func() {
				keys, err := source.Keys(t.Context(), "one")
				if err == nil && (len(keys) != 1 || keys[0].ID != "one") {
					t.Errorf("unexpected keys: %v", keys)
				}
				results <- err
			}()
		}
		synctest.Wait()
		if len(results) != 0 || calls.Load() != 1 {
			t.Errorf("before release: %d results, %d fetches", len(results), calls.Load())
		}
		close(release)
		for range waiters {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
		if got := calls.Load(); got != 1 {
			t.Errorf("got %d fetches, want 1", got)
		}
	})
}

func TestKeysSlowRefetchDoesNotBlockCachedKid(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{}, 1)
		release <- struct{}{} // Let the initial lookup populate the cache.
		source := gatedKeys(release, &calls)
		if _, err := source.Keys(t.Context(), "one"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(jwkhttp.DefaultRefetchInterval)
		done := make(chan error, 1)
		go func() { _, err := source.Keys(t.Context(), "missing"); done <- err }()
		synctest.Wait()
		if len(done) != 0 || calls.Load() != 2 {
			t.Errorf("expected a refresh in progress, got %d fetches", calls.Load())
		}
		// Neither lookup should advance the virtual clock or start another fetch.
		start := time.Now()
		for kid, want := range map[string]int{"one": 1, "other": 0} {
			keys, err := source.Keys(t.Context(), kid)
			if err != nil || len(keys) != want {
				t.Errorf("Keys(%q) = %v, %v", kid, keys, err)
			}
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("lookups blocked for %v", elapsed)
		}
		close(release)
		if err := <-done; err != nil {
			t.Error(err)
		}
		if got := calls.Load(); got != 2 {
			t.Errorf("got %d fetches, want 2", got)
		}
	})
}

func rotatedResponse() *http.Response {
	const body = `{"keys":[{"kid":"two","kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
}

func TestConcurrentRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		source := &jwkhttp.Keys{URL: "https://issuer.example/keys", Client: &http.Client{Transport: fetchFunc(func(r *http.Request) (*http.Response, error) {
			if calls.Add(1) == 1 {
				return keyResponse(), nil
			}
			select {
			case <-release:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			return rotatedResponse(), nil
		})}}
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := source.Keys(canceled, "one"); !errors.Is(err, context.Canceled) || !source.Status().LastAttempt.IsZero() {
			t.Fatal("canceled lookup started a fetch")
		}
		if _, err := source.Keys(t.Context(), "one"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(jwkhttp.DefaultRefetchInterval)
		start := time.Now()
		lookup := func(ctx context.Context) <-chan error {
			result := make(chan error, 1)
			go func() {
				keys, err := source.Keys(ctx, "two")
				if err == nil && (len(keys) != 1 || keys[0].ID != "two") {
					err = errors.New("missing rotated key")
				}
				result <- err
			}()
			return result
		}
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		first := lookup(ctx)
		synctest.Wait()
		second := lookup(t.Context())
		synctest.Wait()
		status := source.Status()
		if !status.Refreshing || !status.LastAttempt.Equal(start) || len(second) != 0 {
			t.Errorf("rotation status %+v, ready results %d", status, len(second))
		}
		stop()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Errorf("first caller: %v", err)
		}
		close(release)
		if err := <-second; err != nil {
			t.Fatal(err)
		}
		if old, err := source.Keys(t.Context(), "one"); err != nil || len(old) != 0 {
			t.Fatalf("retired key: %v, %v", old, err)
		}
		if calls.Load() != 2 || source.Status().Refreshing || !source.Status().LastSuccess.Equal(start) {
			t.Fatalf("calls %d, status %+v", calls.Load(), source.Status())
		}
	})
}

func TestInvalidateDuringFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		var first context.Context
		source := &jwkhttp.Keys{URL: "https://issuer.example/keys", Client: &http.Client{Transport: fetchFunc(func(r *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				first = r.Context()
				<-release // Simulate a late response despite cancellation.
				return keyResponse(), nil
			case 2:
				return rotatedResponse(), nil
			default:
				return nil, errors.New("unexpected fetch")
			}
		})}}
		const n = 16
		results := make(chan error, n)
		for range n {
			go func() {
				keys, err := source.Keys(t.Context(), "one")
				if len(keys) != 0 {
					t.Error("received retired key")
				}
				results <- err
			}()
		}
		synctest.Wait()
		source.Invalidate()
		if first == nil || first.Err() == nil {
			t.Error("old request not canceled")
		}
		for range n {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
		close(release)
		synctest.Wait()
		keys, err := source.Keys(t.Context(), "")
		if err != nil || len(keys) != 1 || keys[0].ID != "two" || calls.Load() != 2 || source.Status().LastError != nil {
			t.Fatalf("keys=%v err=%v fetches=%d status=%+v", keys, err, calls.Load(), source.Status())
		}
	})
}

func TestInvalidateDuringOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		source := &jwkhttp.Keys{URL: "https://issuer.example/keys", Client: &http.Client{Transport: fetchFunc(func(*http.Request) (*http.Response, error) {
			calls++
			if calls == 2 {
				return nil, errors.New("offline")
			}
			return keyResponse(), nil
		})}}
		if _, err := source.Keys(t.Context(), "one"); err != nil {
			t.Fatal(err)
		}
		source.Invalidate()
		source.Invalidate()
		if source.Status() != (jwkhttp.CacheStatus{}) || calls != 1 {
			t.Fatal("expected empty, idle cache")
		}
		for range 2 {
			if keys, err := source.Keys(t.Context(), "one"); len(keys) != 0 || !errors.Is(err, jwkhttp.ErrFetch) {
				t.Fatalf("outage: %v %v", keys, err)
			}
		}
		time.Sleep(jwkhttp.DefaultRefetchInterval)
		if keys, err := source.Keys(t.Context(), "one"); err != nil || len(keys) != 1 || calls != 3 {
			t.Fatalf("recovery: %v %v calls=%d", keys, err, calls)
		}
	})
}
