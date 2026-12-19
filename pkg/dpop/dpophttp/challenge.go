package dpophttp

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/picatz/jose/internal/strictjson"
	"github.com/picatz/jose/pkg/dpop"
)

// Only an explicit challenge can trigger a replay. A response can also
// supply a nonce for later requests without asking for a retry.
func asksForNonce(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusUnauthorized: // RFC 9449 §9
		return slices.ContainsFunc(resp.Header.Values("WWW-Authenticate"), nonceChallenge)
	case http.StatusBadRequest: // RFC 9449 §8
		if resp.Body == nil {
			return false
		}
		const limit = 4096
		head, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		// Preserve the original response, including a read error, when the
		// caller should handle it.
		resp.Body = &restoredBody{head: bytes.NewReader(head), err: err, ReadCloser: resp.Body}
		if err != nil || len(head) > limit || strictjson.CheckDuplicates(head) != nil {
			return false
		}
		var fields map[string]json.RawMessage
		var code string
		return json.Unmarshal(head, &fields) == nil && json.Unmarshal(fields["error"], &code) == nil && code == dpop.ErrorUseNonce
	}
	return false
}

type restoredBody struct {
	head *bytes.Reader
	err  error
	io.ReadCloser
}

func (b *restoredBody) Read(p []byte) (int, error) {
	if b.head.Len() != 0 {
		return b.head.Read(p)
	}
	if b.err != nil {
		err := b.err
		b.err = nil
		return 0, err
	}
	return b.ReadCloser.Read(p)
}

// RFC 9110 §11.6.1 allows several challenges per field. A comma can
// separate challenges or parameters, or occur inside a quoted string.
func nonceChallenge(field string) bool {
	var inDPoP, found, seen bool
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
			inDPoP = strings.EqualFold(name, dpop.AuthorizationScheme)
			seen = false
			part = tail
		}
		if !inDPoP {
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
		found = value == dpop.ErrorUseNonce || value == `"`+dpop.ErrorUseNonce+`"`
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
