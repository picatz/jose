package httpauth

import "strings"

// Credential accepts a single Authorization field with the requested
// scheme, one or more spaces and a token68 (RFC 6750 §2.1, RFC 9449 §7.1).
func Credential(values []string, scheme string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	name, token, ok := strings.Cut(values[0], " ")
	token = strings.TrimLeft(token, " ")
	if !ok || !strings.EqualFold(name, scheme) || !Token68(token) {
		return "", false
	}
	return token, true
}

// Token68 reports whether s matches RFC 9110 §11.2, including optional
// trailing padding. In particular it cannot contain commas or whitespace.
func Token68(s string) bool {
	s = strings.TrimRight(s, "=")
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~+/", c) >= 0) {
			return false
		}
	}
	return s != ""
}
