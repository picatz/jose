package jwkhttp_test

import (
	"cmp"
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/picatz/jose/pkg/jwk/jwkhttp"
)

// Run keepWarm once per issuer after the initial successful lookup.
// The service owns the loop and cancels ctx on shutdown. The random
// delay spreads checks across replicas. Keys still enforces its TTL.
func keepWarm(ctx context.Context, source *jwkhttp.Keys, report func(error)) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute + rand.N(15*time.Second)):
		}
		_, err := source.Keys(ctx, "")
		if ctx.Err() != nil {
			return
		}
		// Usable cached keys can mask a failed refresh.
		report(cmp.Or(err, source.Status().LastError))
	}
}

func TestPeriodicWarmup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		outage := errors.New("issuer unavailable")
		calls := 0
		transport := fetchFunc(func(*http.Request) (*http.Response, error) {
			calls++
			if calls == 2 {
				return nil, outage
			}
			return keyResponse(), nil
		})
		source := &jwkhttp.Keys{
			URL: "https://issuer.example/keys", TTL: 5 * time.Minute,
			Client: &http.Client{Transport: transport},
		}
		if _, err := source.Keys(t.Context(), ""); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var reports []error
		done := make(chan struct{})
		go func() {
			defer close(done)
			keepWarm(ctx, source, func(err error) { reports = append(reports, err) })
		}()
		// Four checks fall before expiry. The fifth triggers a refresh
		// and the sixth can retry even with the shortest random delay.
		time.Sleep(8 * time.Minute)
		synctest.Wait()
		cancel()
		<-done
		if calls != 3 || len(reports) < 6 {
			t.Fatalf("got %d fetches and %d reports", calls, len(reports))
		}
		for i, err := range reports {
			if i == 4 {
				if !errors.Is(err, outage) {
					t.Fatalf("expected refresh failure, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("check %d: %v", i+1, err)
			}
		}
	})
}
