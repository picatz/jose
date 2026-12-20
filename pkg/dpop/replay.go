package dpop

import (
	"container/heap"
	"context"
	"errors"
	"sync"
	"time"
)

// ErrReplayCacheFull is returned by [MemoryReplayCache] when it holds
// its maximum number of unexpired entries. Failing closed keeps an attacker
// from evicting a jti to replay it.
var ErrReplayCacheFull = errors.New("dpop: replay cache full")

// ReplayCacheFunc adapts an atomic check-and-record function to [ReplayCache].
// For a shared store, record jti only if absent and retain it until expires.
// Return true for an existing record and propagate storage errors.
type ReplayCacheFunc func(ctx context.Context, jti string, expires time.Time) (bool, error)

// Seen calls f. A nil function returns an error.
func (f ReplayCacheFunc) Seen(ctx context.Context, jti string, expires time.Time) (bool, error) {
	if f == nil {
		return false, errors.New("dpop: nil replay cache function")
	}
	return f(ctx, jti, expires)
}

// MemoryReplayCache is a bounded, in-process [ReplayCache]. It suits a
// single server instance; a fleet needs a shared store with an atomic
// insert-if-absent, so a proof accepted by one instance is rejected by the
// others.
//
// DPoP proofs are self-signed, so anyone can mint proofs with fresh
// identifiers. An unauthenticated client of an endpoint that checks the
// replay cache before anything else can fill it with unexpired entries, and
// then every client gets [ErrReplayCacheFull] until they expire (MaxAge plus
// Leeway, 5.5 minutes by default). The cache fails closed on purpose, and a
// full cache refuses in constant time. Authenticate the client or check the
// access token ("ath", [Request.AccessToken]) before relying on the cache,
// rate-limit proofs per client ahead of [Verifier.Verify], or size one cache
// per client.
//
// The zero value is not usable; call [NewMemoryReplayCache].
type MemoryReplayCache struct {
	mu      sync.Mutex
	entries map[string]*expiryBatch
	queue   expiryQueue  // earliest deadline first, regardless of arrival order
	last    *expiryBatch // most recently appended batch
	spare   *expiryBatch // one empty batch for reuse
	count   int          // queued identifiers, including expired ones awaiting removal
	max     int
	now     func() time.Time
}

// NewMemoryReplayCache returns a cache holding at most max unexpired
// identifiers. now may be nil to use [time.Now].
func NewMemoryReplayCache(max int, now func() time.Time) *MemoryReplayCache {
	if max <= 0 {
		max = 1
	}
	if now == nil {
		now = time.Now
	}
	return &MemoryReplayCache{entries: make(map[string]*expiryBatch), max: max, now: now}
}

// Seen implements [ReplayCache].
func (c *MemoryReplayCache) Seen(_ context.Context, jti string, expires time.Time) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	current := c.now()
	if entry := c.entries[jti]; entry != nil && current.Before(entry.expires) {
		return true, nil
	}
	// Count queued records, not distinct IDs. Reusing expired IDs must
	// never let the queue grow beyond the configured limit.
	if c.count == c.max {
		if current.Before(c.queue[0].expires) {
			return false, ErrReplayCacheFull
		}
		c.expireBatch()
	}
	if c.last == nil || c.last.expires != expires || len(c.last.ids) == maxBatchSize {
		batch := c.spare
		c.spare = nil
		if batch == nil {
			batch = new(expiryBatch)
		}
		batch.expires = expires
		c.last = batch
		heap.Push(&c.queue, batch)
	}
	c.count++
	c.last.ids = append(c.last.ids, jti)
	c.entries[jti] = c.last
	return false, nil
}

// expireBatch removes the earliest batch with c.mu held. An expired ID
// may have been recorded again before the cache reached capacity.
func (c *MemoryReplayCache) expireBatch() {
	batch := heap.Pop(&c.queue).(*expiryBatch)
	for _, id := range batch.ids {
		if c.entries[id] == batch {
			delete(c.entries, id)
		}
	}
	c.count -= len(batch.ids)
	clear(batch.ids)
	batch.ids = batch.ids[:0]
	c.spare = batch
	if batch == c.last {
		c.last = nil
	}
}

// Proofs often share a second-resolution iat. Group equal deadlines to
// amortize heap operations, but bound the cleanup work of any one call.
const maxBatchSize = 64

type expiryBatch struct {
	expires time.Time
	ids     []string
}

type expiryQueue []*expiryBatch

func (q expiryQueue) Len() int           { return len(q) }
func (q expiryQueue) Less(i, j int) bool { return q[i].expires.Before(q[j].expires) }
func (q expiryQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *expiryQueue) Push(v any)        { *q = append(*q, v.(*expiryBatch)) }
func (q *expiryQueue) Pop() any {
	last := len(*q) - 1
	batch := (*q)[last]
	(*q)[last] = nil
	*q = (*q)[:last]
	return batch
}
