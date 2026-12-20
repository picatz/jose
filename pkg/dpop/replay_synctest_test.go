package dpop_test

import (
	"errors"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/picatz/jose/pkg/dpop"
)

func TestReplayCacheConcurrentExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := dpop.NewMemoryReplayCache(1, nil)
		expiry := time.Now().Add(time.Minute)
		const callers = 16
		results := make(chan bool, callers)
		for range callers {
			go func() {
				seen, err := cache.Seen(t.Context(), "first", expiry)
				if err != nil {
					t.Error(err)
				}
				results <- seen
			}()
		}
		fresh := 0
		for range callers {
			if !<-results {
				fresh++
			}
		}
		if fresh != 1 {
			t.Fatalf("%d first observations, want 1", fresh)
		}
		time.Sleep(time.Minute - time.Nanosecond)
		if _, err := cache.Seen(t.Context(), "next", expiry.Add(time.Minute)); !errors.Is(err, dpop.ErrReplayCacheFull) {
			t.Fatalf("before expiry: %v", err)
		}
		time.Sleep(time.Nanosecond)
		if seen, err := cache.Seen(t.Context(), "next", expiry.Add(time.Minute)); seen || err != nil {
			t.Fatalf("at expiry: seen=%t err=%v", seen, err)
		}
	})
}

func TestConcurrentProofVerification(t *testing.T) {
	signer := newSigner(t, newP256(t))
	req := dpop.Request{
		Method:      http.MethodGet,
		URI:         "https://api.example/v1/orders?limit=10",
		AccessToken: "access-token",
		Thumbprint:  signer.Thumbprint(),
	}
	proof, err := signer.Proof(req.Method, req.URI, dpop.ProofOptions{AccessToken: req.AccessToken})
	if err != nil {
		t.Fatal(err)
	}
	verifier := dpop.Verifier{Now: clock, Replay: dpop.NewMemoryReplayCache(1, clock)}
	const callers = 16
	results := make(chan error, callers)
	for range callers {
		go func() {
			_, err := verifier.Verify(t.Context(), proof, req)
			results <- err
		}()
	}
	accepted := 0
	for range callers {
		if err := <-results; err == nil {
			accepted++
		} else if !errors.Is(err, dpop.ErrReplay) {
			t.Errorf("Verify: %v", err)
		}
	}
	if accepted != 1 {
		t.Fatalf("accepted %d copies, want 1", accepted)
	}
}

// Reclaiming an expired batch must not remove a newer use of the same ID.
func TestReplayCacheReusedID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := dpop.NewMemoryReplayCache(3, nil)
		start := time.Now()
		check := func(id string, expiry time.Duration, want bool) {
			t.Helper()
			seen, err := cache.Seen(t.Context(), id, start.Add(expiry))
			if seen != want || err != nil {
				t.Fatalf("Seen(%q) = %v, %v, want %v, nil", id, seen, err, want)
			}
		}
		check("a", time.Second, false)
		check("b", time.Second, false)
		time.Sleep(time.Second)
		check("a", time.Minute, false)
		check("c", time.Minute, false)
		check("a", time.Minute, true)
		check("b", time.Minute, false)
		if _, err := cache.Seen(t.Context(), "d", start.Add(time.Minute)); !errors.Is(err, dpop.ErrReplayCacheFull) {
			t.Fatalf("at capacity: %v", err)
		}
	})
}

// A burst may span multiple batches. Keep an unrelated live ID throughout
// and race callers to replace every expired ID at the same instant.
func TestReplayCacheConcurrentTurnover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const burst = 150
		cache := dpop.NewMemoryReplayCache(burst+1, nil)
		ctx := t.Context()
		end := time.Now().Add(time.Minute)
		if seen, err := cache.Seen(ctx, "live", end); seen || err != nil {
			t.Fatalf("initial insert: %t, %v", seen, err)
		}
		for round := range 3 {
			expiry := time.Now().Add(time.Second)
			var wg sync.WaitGroup
			for i := range burst {
				wg.Go(func() {
					id := strconv.Itoa(round*burst + i)
					if seen, err := cache.Seen(ctx, id, expiry); seen || err != nil {
						t.Errorf("insert %q: %t, %v", id, seen, err)
					}
					if seen, err := cache.Seen(ctx, id, expiry); !seen || err != nil {
						t.Errorf("repeat %q: %t, %v", id, seen, err)
					}
				})
			}
			wg.Wait()
			if seen, err := cache.Seen(ctx, "live", end); !seen || err != nil {
				t.Fatalf("live: %t, %v", seen, err)
			}
			if _, err := cache.Seen(ctx, "extra", end); !errors.Is(err, dpop.ErrReplayCacheFull) {
				t.Fatalf("full: %v", err)
			}
			time.Sleep(time.Second)
		}
	})
}
