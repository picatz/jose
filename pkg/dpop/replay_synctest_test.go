//go:build go1.25

package dpop_test

import (
	"errors"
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
