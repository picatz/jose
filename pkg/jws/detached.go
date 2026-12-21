package jws

import (
	"slices"
	"strings"

	"github.com/picatz/jose/internal/base64url"
	"github.com/picatz/jose/pkg/header"
)

// unencodedPayload reports whether h asks for an unencoded payload
// ("b64": false, RFC 7797 §3). Because "b64" changes what is signed, a
// header carrying it must list it in "crit" (RFC 7797 §6), whatever its
// value; a header that does not is refused.
func unencodedPayload(h Header) (bool, error) {
	value, ok := h[header.Base64URLEncodePayload]
	if !ok {
		return false, nil
	}
	b64, ok := value.(bool)
	if !ok {
		return false, fail(ErrFormat, "header parameter %q must be a boolean", header.Base64URLEncodePayload)
	}
	if !listsCritical(h, header.Base64URLEncodePayload) {
		return false, fail(ErrFormat, "header parameter %q must be listed in %q", header.Base64URLEncodePayload, header.Critical)
	}
	return !b64, nil
}

// listsCritical reports whether name appears in the "crit" array of h.
func listsCritical(h Header, name string) bool {
	crit, ok := h[header.Critical].([]any)
	if !ok {
		// A header built in Go may hold []string rather than decoded JSON.
		names, ok := h[header.Critical].([]string)
		return ok && slices.Contains(names, name)
	}
	return slices.Contains(crit, any(name))
}

// ParseDetached parses a compact JWS whose payload travels separately
// (RFC 7515 Appendix F): input is "header..signature" and payload holds the
// payload octets as they were signed.
//
// ParseDetached also accepts the unencoded payload option ("b64": false,
// listed in "crit", RFC 7797), which is how detached content such as HTTP
// message bodies is usually signed. Calling ParseDetached is the opt-in:
// [Parse] still refuses "b64". Verify the result with [Signature.Verify] as
// usual; it covers payload exactly as given.
func ParseDetached(input string, payload []byte) (*Signature, error) {
	encodedHeader, signature, ok := splitDetached(input)
	if !ok {
		return nil, fail(ErrFormat, `invalid detached JWS: want "header..signature"`)
	}

	t, err := parseCompactHeader(encodedHeader, nil)
	if err != nil {
		return nil, err
	}
	if err := t.decodeSignature(signature); err != nil {
		return nil, err
	}
	t.Payload = slices.Clone(payload)
	t.raw = input
	if !t.unencoded {
		// String returns the attached form. Encode directly into its storage.
		var dst strings.Builder
		dst.Grow(len(input) + base64url.EncodedLen(len(payload)))
		dst.WriteString(encodedHeader)
		dst.WriteByte('.')
		base64url.Write(&dst, payload)
		dst.WriteByte('.')
		dst.WriteString(signature)
		t.raw = dst.String()
	}
	return t, nil
}

// splitDetached splits "header..signature".
func splitDetached(input string) (encodedHeader, signature string, ok bool) {
	encodedHeader, rest, found := strings.Cut(input, "..")
	if !found || encodedHeader == "" || rest == "" || strings.Contains(rest, ".") || strings.Contains(encodedHeader, ".") {
		return "", "", false
	}
	return encodedHeader, rest, true
}

// Detached returns the compact serialization with the payload left out,
// "header..signature" (RFC 7515 Appendix F). Send the payload some other
// way and verify with [ParseDetached].
func (t *Signature) Detached() (string, error) {
	compact, err := t.compact()
	if err != nil {
		return "", err
	}
	if t.unencoded {
		return compact, nil
	}
	protected, rest, _ := strings.Cut(compact, ".")
	_, signature, ok := strings.CutLast(rest, ".")
	if !ok {
		return "", fail(ErrFormat, "invalid compact JWS")
	}
	return protected + ".." + signature, nil
}
