package jwkhttp_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/picatz/jose/pkg/jwk/jwkhttp"
)

// Measure steady-state key selection after the first fetch.
func BenchmarkCachedKeys(b *testing.B) {
	transport := fetchFunc(func(*http.Request) (*http.Response, error) {
		return keyResponse(), nil
	})
	source := &jwkhttp.Keys{
		URL:    "https://issuer.example/.well-known/jwks.json",
		Client: &http.Client{Transport: transport},
	}
	ctx := b.Context()
	if _, err := source.Keys(ctx, "one"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		keys, err := source.Keys(ctx, "one")
		if err != nil || len(keys) != 1 || keys[0].ID != "one" {
			b.Fatalf("lookup: %v, %v", keys, err)
		}
	}
}

// BenchmarkKeySelection exercises concurrent lookups across a warm issuer set.
// The repeated public material isolates lookup cost from key generation.
func BenchmarkKeySelection(b *testing.B) {
	for _, size := range []int{8, 128, 1024} {
		b.Run(fmt.Sprintf("keys=%d", size), func(b *testing.B) {
			var body bytes.Buffer
			ids := make([]string, size)
			body.WriteString(`{"keys":[`)
			for i := range ids {
				if i > 0 {
					body.WriteByte(',')
				}
				ids[i] = "signing-" + strconv.Itoa(i)
				fmt.Fprintf(&body, `{"kid":%q,"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`, ids[i])
			}
			body.WriteString(`]}`)
			var calls atomic.Int32
			transport := fetchFunc(func(*http.Request) (*http.Response, error) {
				calls.Add(1)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body.Bytes()))}, nil
			})
			k := &jwkhttp.Keys{URL: "https://issuer.example/keys", Client: &http.Client{Transport: transport}}
			ctx := b.Context()
			if _, err := k.Keys(ctx, ""); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				i := 0
				for pb.Next() {
					id := ids[i%size]
					keys, err := k.Keys(ctx, id)
					if err != nil || len(keys) != 1 || keys[0].ID != id {
						b.Errorf("lookup %q: %v, %v", id, keys, err)
						return
					}
					i++
				}
			})
			b.StopTimer()
			if calls.Load() != 1 {
				b.Fatalf("unexpected fetches: %d", calls.Load())
			}
		})
	}
}
