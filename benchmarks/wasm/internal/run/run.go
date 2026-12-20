// Package run measures verification in a standalone Go program. Keep
// fixture generation, testing and other adapters out of the linked binary.
package run

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	Issuer   = "https://issuer.example"
	Audience = "https://api.example"
	Leeway   = 30 * time.Second
)

// Verify accepts a compact JWT only after checking signature and claims.
type Verify func(string) bool

// Main reads fixture rows from the host. An adapter returns nil for
// unsupported algorithms, never a substitute signing method.
func Main(adapter func(string, any) Verify) {
	if len(os.Args) != 2 {
		panic("expected sample count")
	}
	n, err := strconv.Atoi(os.Args[1])
	if err != nil || n < 1 {
		panic("expected positive sample count")
	}
	for line := range strings.Lines(input()) {
		fields := strings.Fields(line)
		if len(fields) != 7 {
			panic("bad fixture row")
		}
		alg, valid := fields[0], fields[2]
		der, err := base64.RawURLEncoding.DecodeString(fields[1])
		if err != nil {
			panic(err)
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			panic(err)
		}
		verify := adapter(alg, pub)
		if verify == nil {
			continue
		}
		if !verify(valid) {
			panic("rejected valid " + alg)
		}
		for i, raw := range fields[3:] {
			if verify(raw) {
				panic(fmt.Sprintf("%s accepted negative fixture %d", alg, i))
			}
		}
		// Change a complete base64url digit, keeping the signature canonical.
		i := strings.LastIndexByte(valid, '.') + 1
		replacement := "A"
		if valid[i] == 'A' {
			replacement = "B"
		}
		bad := valid[:i] + replacement + valid[i+1:]
		if verify(bad) {
			panic("accepted wrong signature")
		}
		measure(n, alg, "valid", valid, verify, true)
		measure(n, alg, "expired", fields[5], verify, false)
	}
}

func measure(n int, alg, kind, raw string, verify Verify, want bool) {
	check := func() {
		if verify(raw) != want {
			panic("unexpected verification result: " + alg + " " + kind)
		}
	}
	// Calibrate outside the measured samples, including V8 warmup.
	// Ensure even the slowest signature gets more than one warmup batch.
	for range 32 {
		check()
	}
	count := 8
	for {
		start := time.Now()
		for range count {
			check()
		}
		if time.Since(start) >= 40*time.Millisecond || count >= 4096 {
			break
		}
		count *= 2
	}
	var before, after runtime.MemStats
	for range n {
		runtime.ReadMemStats(&before)
		start := time.Now()
		for range count {
			check()
		}
		ns := time.Since(start).Nanoseconds()
		runtime.ReadMemStats(&after)
		fmt.Printf("%s %s %d %d %d %d %d\n", alg, kind, len(raw), count, ns, after.TotalAlloc-before.TotalAlloc, after.Mallocs-before.Mallocs)
	}
}
