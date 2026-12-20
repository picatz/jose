package dpop_test

import (
	"errors"
	"testing"
	"time"

	"github.com/picatz/jose/pkg/dpop"
)

// FuzzReplayCache compares Seen with a small model that removes every
// expired identifier before each request. Expiries may arrive out of order.
func FuzzReplayCache(f *testing.F) {
	f.Add(uint8(1), []byte{0, 0, 2, 0, 0, 5, 1, 1, 2, 1, 1, 2})
	f.Add(uint8(3), []byte{0, 1, 5, 0, 2, 1, 0, 3, 5, 1, 2, 7, 4, 4, 2, 0, 2, 1})
	f.Add(uint8(0), []byte{0, 1, 1, 0, 2, 1, 1, 2, 1})
	f.Fuzz(func(t *testing.T, size uint8, ops []byte) {
		if len(ops) > 3*1024 {
			return
		}
		limit := int(size % 16)
		now := fixedNow
		cache := dpop.NewMemoryReplayCache(limit, func() time.Time { return now })
		live := make(map[string]time.Time)
		for len(ops) >= 3 {
			now = now.Add(time.Duration(ops[0]%4) * time.Second)
			id := string([]byte{ops[1] % 24})
			expiry := now.Add(time.Duration(ops[2]%16) * time.Second)
			ops = ops[3:]
			for key, end := range live {
				if !now.Before(end) {
					delete(live, key)
				}
			}
			_, duplicate := live[id]
			var want error
			if !duplicate {
				if len(live) >= max(1, limit) {
					want = dpop.ErrReplayCacheFull
				} else {
					live[id] = expiry
				}
			}
			seen, err := cache.Seen(t.Context(), id, expiry)
			if seen != duplicate || !errors.Is(err, want) {
				t.Fatalf("at %v, Seen(%q, %v) = (%t, %v), want (%t, %v)", now, id, expiry, seen, err, duplicate, want)
			}
		}
	})
}
