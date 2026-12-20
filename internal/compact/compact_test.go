package compact

import (
	"strings"
	"testing"
)

func FuzzSplit(f *testing.F) {
	for _, s := range []string{"", "..", "a.b.c", "a..b.c.d", "a.b.c.d.e.", strings.Repeat(".", 1024)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, n := range []int{3, 5} {
			parts := make([]string, n)
			ok := Split(s, parts)
			if ok != (strings.Count(s, ".") == n-1) || ok && strings.Join(parts, ".") != s {
				t.Fatalf("Split(%q, %d) = %q, %t", s, n, parts, ok)
			}
		}
	})
}
