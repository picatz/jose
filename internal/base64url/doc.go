// Package base64url encodes and decodes the unpadded base64url form used
// throughout JOSE, as defined in RFC 4648 Section 5 and RFC 7515 Section 2.
//
// It is a thin wrapper over [encoding/base64.RawURLEncoding] in strict mode:
// padding is rejected and the unused trailing bits of the final character
// must be zero, and the CR and LF that [encoding/base64] otherwise skips are
// rejected, so every value has exactly one valid encoding.
//
// http://www.rfc-editor.org/rfc/rfc4648#section-5
package base64url
