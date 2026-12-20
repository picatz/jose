package base64url

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
)

var enc = base64.RawURLEncoding.Strict()

// Encode returns the unpadded base64url encoding of b. Empty input yields an
// empty string.
func Encode(b []byte) string {
	var dst strings.Builder
	dst.Grow(EncodedLen(len(b)))
	Write(&dst, b)
	return dst.String()
}

// Write appends the encoding of src to dst without a full-size temporary.
// Each non-final chunk must contain a whole number of three-byte groups.
func Write(dst *strings.Builder, src []byte) {
	var buf [1024]byte
	for chunk := range slices.Chunk(src, len(buf)/4*3) {
		dst.Write(AppendEncode(buf[:0], chunk))
	}
}

// Decode returns the bytes encoded by the unpadded base64url string s.
// Empty input yields empty output. A CR or LF anywhere is an error.
func Decode(s string) ([]byte, error) {
	return AppendDecode([]byte{}, s)
}

// DecodedLen returns the decoded length for n unpadded characters.
func DecodedLen(n int) int { return enc.DecodedLen(n) }

// AppendDecode appends a strict, unpadded segment to dst.
// On failure it returns nil and may have overwritten spare capacity.
func AppendDecode(dst []byte, s string) ([]byte, error) {
	// The standard decoder silently skips these, so one value would have
	// several valid strings. IndexByte uses vectorized scans on amd64.
	if strings.IndexByte(s, '\r') >= 0 || strings.IndexByte(s, '\n') >= 0 {
		return nil, fmt.Errorf("base64url: line break in input")
	}
	b, err := enc.AppendDecode(dst, []byte(s))
	if err != nil {
		return nil, fmt.Errorf("base64url: %w", err)
	}
	return b, nil
}

// EncodedLen returns the size of the unpadded encoding of n bytes.
func EncodedLen(n int) int { return enc.EncodedLen(n) }

// AppendEncode appends the unpadded encoding of src to dst.
func AppendEncode(dst, src []byte) []byte { return enc.AppendEncode(dst, src) }
