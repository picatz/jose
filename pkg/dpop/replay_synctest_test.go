package dpop_test

import (
	"errors"
	"net/http"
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
