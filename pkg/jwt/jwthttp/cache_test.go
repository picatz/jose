package jwthttp_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/picatz/jose/pkg/jwt/jwthttp"
)

func ExampleTokenCache() {
	exchanges := 0
	cache := &jwthttp.TokenCache{
		RefreshBefore: time.Minute,
		Refresh: func(ctx context.Context) (string, time.Time, error) {
			// Replace with your provider's token exchange and expiry.
			exchanges++
			return "access-token", time.Now().Add(time.Hour), nil
		},
	}
	transport := &jwthttp.Transport{Host: "api.example", Token: cache.Token}
	for range 2 {
		if _, err := transport.Token(context.Background()); err != nil {
			panic(err)
		}
	}
	fmt.Println(exchanges)
	// Output: 1
}

func TestTokenCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type userKey struct{}
		calls := 0
		cache := &jwthttp.TokenCache{
			RefreshBefore: time.Minute,
			Refresh: func(ctx context.Context) (string, time.Time, error) {
				if ctx.Value(userKey{}) != nil {
					t.Error("request identity reached shared refresh")
				}
				calls++
				time.Sleep(time.Second)
				return fmt.Sprintf("token-%d", calls), time.Now().Add(time.Hour), nil
			},
		}
		ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), userKey{}, "alice"), time.Millisecond)
		defer cancel()
		go func() {
			if token, err := cache.Token(ctx); token != "" || !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("short wait: %q %v", token, err)
			}
		}()
		synctest.Wait()
		for range 64 {
			go func() {
				if token, err := cache.Token(t.Context()); token != "token-1" || err != nil {
					t.Errorf("shared: %q %v", token, err)
				}
			}()
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if calls != 1 {
			t.Fatalf("refresh calls: %d", calls)
		}
		time.Sleep(59*time.Minute - time.Second - time.Nanosecond)
		if token, err := cache.Token(t.Context()); token != "token-1" || err != nil {
			t.Fatalf("cached: %q %v", token, err)
		}
		time.Sleep(time.Nanosecond)
		if token, err := cache.Token(t.Context()); token != "token-2" || err != nil {
			t.Fatalf("boundary: %q %v", token, err)
		}
	})
}

func TestTokenCacheFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failed := errors.New("provider down")
		calls := 0
		cache := &jwthttp.TokenCache{Timeout: time.Second, Refresh: func(ctx context.Context) (string, time.Time, error) {
			calls++
			exp := time.Now().Add(time.Minute)
			switch calls {
			case 1:
				return "one", exp, nil
			case 2:
				time.Sleep(time.Millisecond)
				return "partial", exp, failed
			case 3:
				<-ctx.Done()
				return "late", exp, nil
			case 4:
				return "invalid token", exp, nil
			case 5:
				return "expired", time.Now(), nil
			default:
				return "new", exp, nil
			}
		}}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := cache.Token(ctx); !errors.Is(err, context.Canceled) || calls != 0 {
			t.Fatal("started canceled lookup")
		}
		if token, err := cache.Token(t.Context()); token != "one" || err != nil {
			t.Fatal(token, err)
		}
		time.Sleep(time.Minute)
		for range 16 {
			go func() {
				if token, err := cache.Token(t.Context()); token != "" || !errors.Is(err, failed) {
					t.Errorf("failed refresh: %q %v", token, err)
				}
			}()
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if calls != 2 {
			t.Fatalf("refresh calls: %d", calls)
		}
		if token, err := cache.Token(t.Context()); token != "" || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(token, err)
		}
		for range 2 {
			if token, err := cache.Token(t.Context()); token != "" || err == nil {
				t.Fatal("accepted invalid refresh")
			}
		}
		if token, err := cache.Token(t.Context()); token != "new" || err != nil {
			t.Fatal(token, err)
		}
	})
}

func TestTokenCacheConfiguration(t *testing.T) {
	unexpected := func(context.Context) (string, time.Time, error) {
		t.Error("unexpected refresh")
		return "", time.Time{}, nil
	}
	for _, c := range []*jwthttp.TokenCache{
		{},
		{Refresh: unexpected, Timeout: -time.Second},
		{Refresh: unexpected, RefreshBefore: -time.Second},
		{RefreshBefore: time.Minute, Refresh: func(context.Context) (string, time.Time, error) {
			return "short-lived", time.Now().Add(time.Second), nil
		}},
	} {
		if got, err := c.Token(t.Context()); err == nil || got != "" {
			t.Fatal("accepted invalid cache configuration or lifetime")
		}
	}
}

func BenchmarkTokenCache(b *testing.B) {
	cache := &jwthttp.TokenCache{Refresh: func(context.Context) (string, time.Time, error) {
		return "access-token", time.Now().Add(time.Hour), nil
	}}
	ctx := b.Context()
	if _, err := cache.Token(ctx); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := cache.Token(ctx); err != nil {
				b.Error(err)
				return
			}
		}
	})
}
