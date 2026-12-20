package compact

import "strings"

// Split fills parts with the dot-separated segments of s, including empty
// segments. It reports whether s had exactly len(parts) segments.
func Split(s string, parts []string) bool {
	n := 0
	for part := range strings.SplitSeq(s, ".") {
		if n == len(parts) {
			return false
		}
		parts[n] = part
		n++
	}
	return n == len(parts)
}
