package dpophttp

import (
	"bytes"
	"io"
	"net/http"
	"slices"

	"github.com/picatz/jose/internal/httpauth"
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
		if err != nil || len(head) > limit {
			return false
		}
		var response struct {
			Code string `json:"error"`
		}
		return strictjson.Unmarshal(head, &response) == nil && response.Code == dpop.ErrorUseNonce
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

func nonceChallenge(field string) bool {
	return httpauth.ChallengeError(field, dpop.AuthorizationScheme, dpop.ErrorUseNonce)
}
