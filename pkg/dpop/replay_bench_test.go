package dpop_test

import (
	"errors"
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/dpop"
)

// BenchmarkReplayCache advances a shared clock by one second per batch.
// The cache holds one complete window. After warmup every batch replaces
// expired proofs, with no idle time between windows.
func BenchmarkReplayCache(b *testing.B) {
	const window = int((dpop.DefaultMaxAge + dpop.DefaultLeeway) / time.Second)
	for _, tc := range []struct {
		name           string
		batch, seconds int
	}{
		{"Staggered", 1, window},
		{"Steady", 32, window},
		{"Burst", 32 * window, 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			capacity := tc.batch * tc.seconds
			var tick atomic.Int64
			now := func() time.Time { return fixedNow.Add(time.Duration(tick.Load()/int64(tc.batch)) * time.Second) }
			// Leave one slot for a worker descheduled for an entire window.
			cache := dpop.NewMemoryReplayCache(capacity+1, now)
			ctx := b.Context()
			for i := range capacity {
				expires := fixedNow.Add(time.Duration(i/tc.batch+1) * time.Second)
				if seen, err := cache.Seen(ctx, fmt.Sprintf("warm-%d", i), expires); err != nil || seen {
					b.Fatalf("warmup: %v, %v", seen, err)
				}
			}
			tick.Store(int64(tc.batch - 1))
			// Reuse identifiers only after an entire window. Each worker owns
			// its own ring so a delayed goroutine cannot race a later reuse.
			ids := make([][]string, runtime.GOMAXPROCS(0))
			for worker := range ids {
				ids[worker] = make([]string, capacity+1)
				for i := range ids[worker] {
					ids[worker][i] = fmt.Sprintf("%d-%020d", worker, i)
				}
			}
			var worker atomic.Int64
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				ring := ids[worker.Add(1)-1]
				i := 0
				for pb.Next() {
					sec := tick.Add(1) / int64(tc.batch)
					expiry := fixedNow.Add(time.Duration(sec+int64(tc.seconds)) * time.Second)
					if seen, err := cache.Seen(ctx, ring[i], expiry); err != nil || seen {
						b.Errorf("insert: %v, %v", seen, err)
						return
					}
					i = (i + 1) % len(ring)
				}
			})
		})
	}
	cache := dpop.NewMemoryReplayCache(1, clock)
	ctx := b.Context()
	expiry := fixedNow.Add(time.Minute)
	if _, err := cache.Seen(ctx, "live", expiry); err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name, id string
		seen     bool
		err      error
	}{
		{"Duplicate", "live", true, nil}, {"Full", "other", false, dpop.ErrReplayCacheFull},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					seen, err := cache.Seen(ctx, tc.id, expiry)
					if seen != tc.seen || !errors.Is(err, tc.err) {
						b.Errorf("Seen: %v, %v", seen, err)
						return
					}
				}
			})
		})
	}
}
