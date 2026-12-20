package httpauth

import "strings"

// ChallengeError reports whether field contains a challenge for scheme
// with the specified error code. It accepts token and quoted token values.
//
// RFC 9110 §11.6.1 allows several challenges per field. A comma can
// separate challenges or parameters, or occur inside a quoted string.
func ChallengeError(field, scheme, code string) bool {
	var matches, found, seen bool
	for field != "" {
		part, rest, ok := nextPart(field)
		if !ok {
			return false
		}
		field = rest
		part = strings.Trim(part, " \t")
		if part == "" {
			continue
		}
		// A parameter has an equals sign after its name and optional whitespace.
		i := strings.IndexAny(part, " \t=")
		if i < 0 {
			i = len(part)
		}
		name, tail := part[:i], strings.TrimLeft(part[i:], " \t")
		if !strings.HasPrefix(tail, "=") {
			if found {
				return true
			}
			matches = strings.EqualFold(name, scheme)
			seen = false
			part = tail
		}
		if !matches {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "error") {
			continue
		}
		if seen {
			return false
		}
		seen = true
		value = strings.TrimSpace(value)
		found = value == code || value == `"`+code+`"`
	}
	return found
}

func nextPart(s string) (part, rest string, ok bool) {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if quoted {
				i++
			}
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				return s[:i], s[i+1:], true
			}
		}
	}
	return s, "", !quoted
}
