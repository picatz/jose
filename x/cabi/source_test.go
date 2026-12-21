package main

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk/thumbprint"
	"github.com/picatz/jose/pkg/jwt"
)

func TestDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := dynamic(jwa.Ed25519, "issuer", "audience")
		deadline := time.Now().Unix() + 1
		if err := e.publish(1, deadline, keySet(edKey)); err != nil {
			t.Fatal(err)
		}
		if !e.source.available() {
			t.Fatal("unavailable before deadline")
		}
		time.Sleep(time.Second)
		if e.source.available() {
			t.Fatal("snapshot survived deadline")
		}
		if err := e.publish(1, deadline+5, keySet(edKey)); !errors.Is(err, errStale) {
			t.Fatalf("rollback: %v", err)
		}
		if err := e.publish(2, deadline+5, keySet(edKey)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRevokeDuringRotation(t *testing.T) {
	e := dynamic(jwa.Ed25519, "issuer", "audience")
	until := time.Now().Unix() + 600
	raw := keySet(edKey, strings.Replace(edKey, `"a"`, `"b"`, 1))
	if err := e.publish(1, until, raw); err != nil {
		t.Fatal(err)
	}
	id, err := thumbprint.FromPublicKey(e.Verifier.Keys.(jwt.Keys)[0].Public)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			if err := e.publish(uint64(i+2), until, raw); err != nil && !errors.Is(err, errStale) {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if err := e.revoke(id); err != nil {
				t.Error(err)
			}
			e.source.mu.RLock()
			defer e.source.mu.RUnlock()
			if len(e.Verifier.Keys.(jwt.Keys)) != 0 {
				t.Error("revoked alias returned")
			}
		})
	}
	wg.Wait()
	if e.source.revision != 33 {
		t.Fatalf("revision %d", e.source.revision)
	}
}

func BenchmarkPublish(b *testing.B) {
	e := dynamic(jwa.Ed25519, "issuer", "audience")
	raw := keySet(edKey)
	until := time.Now().Unix() + 600
	var revision uint64
	for b.Loop() {
		revision++
		if err := e.publish(revision, until, raw); err != nil {
			b.Fatal(err)
		}
	}
}
