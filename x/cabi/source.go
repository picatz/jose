package main

import (
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk/thumbprint"
	"github.com/picatz/jose/pkg/jwt"
)

type entry struct {
	*verifier
	source *source // nil for immutable verifiers
}

// A reader holds mu through the output copy. A successful write drains
// verification using the previous policy on this handle only.
type source struct {
	mu       sync.RWMutex
	alg      jwa.Algorithm
	revision uint64
	until    int64
	revoked  map[string]bool
}

var errStale = errors.New("stale key snapshot")

func dynamic(alg jwa.Algorithm, issuer, audience string) *entry {
	return &entry{policy(alg, nil, issuer, audience), &source{alg: alg, revoked: make(map[string]bool)}}
}

func (e *entry) publish(revision uint64, until int64, raw []byte) error {
	s := e.source
	keys, err := parseSnapshot(raw, s.alg)
	if err != nil || revision == 0 {
		return errKeys
	}
	ids := make([]string, len(keys))
	for i, key := range keys {
		ids[i], err = thumbprint.FromPublicKey(key.Public)
		if err != nil {
			return errKeys
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if revision <= s.revision || until <= time.Now().Unix() {
		return errStale
	}
	allowed := keys[:0]
	for i, key := range keys {
		if !s.revoked[ids[i]] {
			allowed = append(allowed, key)
		}
	}
	clear(keys[len(allowed):])
	e.Verifier.Keys = allowed
	s.revision, s.until = revision, until
	return nil
}

func (e *entry) revoke(id string) error {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if len(id) != 43 || err != nil || len(decoded) != 32 {
		return errKeys
	}
	s := e.source
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked[id] {
		return nil
	}
	var allowed jwt.Keys
	for _, key := range e.Verifier.Keys.(jwt.Keys) {
		current, err := thumbprint.FromPublicKey(key.Public)
		if err != nil {
			return errKeys
		}
		if current != id {
			allowed = append(allowed, key)
		}
	}
	s.revoked[id] = true
	e.Verifier.Keys = allowed
	return nil
}

// The caller holds the read lock throughout verification.
func (s *source) available() bool { return time.Now().Unix() < s.until }
