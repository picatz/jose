package jwt

import (
	"regexp"
	"testing"
)

// Compare the byte scanner with the scope and scope-token ABNF in RFC 6749 §3.3.
func FuzzScope(f *testing.F) {
	const token = `[\x21\x23-\x5B\x5D-\x7E]+`
	grammar := regexp.MustCompile("^" + token + "( " + token + ")*$")
	for _, s := range []string{"", "read", "read write", "a  b", "a\nb", "a\\b", "a\"b", "! #[ ]~", "é"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := validScope(s), grammar.MatchString(s); got != want {
			t.Fatalf("validScope(%q) = %t, want %t", s, got, want)
		}
	})
}
