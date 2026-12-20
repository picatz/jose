package base64url

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, in := range [][]byte{nil, {}, {0}, {0xff, 0xfe}, []byte("hello world"), bytes.Repeat([]byte{0xfb, 0xff}, 50)} {
		s := Encode(in)
		out, err := Decode(s)
		if err != nil {
			t.Fatalf("Decode(%q): %v", s, err)
		}
		if !bytes.Equal(in, out) {
			t.Fatalf("round trip %x -> %q -> %x", in, s, out)
		}
	}
	if Encode(nil) != "" {
		t.Fatal("empty input must encode to empty string")
	}
}

func TestDecodeRejects(t *testing.T) {
	for _, s := range []string{"YQ==", "YQ=", "Y", "a+b/", "YR", "YQ Q"} {
		if _, err := Decode(s); err == nil {
			t.Errorf("Decode(%q) succeeded, want error", s)
		}
	}
	if b, err := Decode("YQ"); err != nil || string(b) != "a" {
		t.Errorf("Decode(YQ) = %q, %v", b, err)
	}
}

func TestDecodeRejectsLineBreaks(t *testing.T) {
	for _, s := range []string{"Y\nQ", "YQ\n", "Y\rQ", "\r\nYQ", "YW\r\nJj"} {
		if _, err := Decode(s); err == nil {
			t.Errorf("Decode(%q) succeeded, want error", s)
		}
	}
}

// Decoding alone must enforce canonical, unpadded base64url.
func FuzzCanonical(f *testing.F) {
	for _, s := range []string{"", "YQ", "YR", "YQ==", "Y\nQ", "_w", "+/8"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		want, err := base64.RawURLEncoding.Strict().DecodeString(s)
		data, decodeErr := Decode(s)
		dst := make([]byte, 1, 1+DecodedLen(len(s)))
		dst[0] = 42
		got, appendErr := AppendDecode(dst, s)
		if err != nil || strings.ContainsAny(s, "\r\n") {
			if decodeErr == nil || appendErr == nil || data != nil || got != nil {
				t.Fatalf("accepted noncanonical %q", s)
			}
			return
		}
		if decodeErr != nil || !bytes.Equal(data, want) || Encode(data) != s {
			t.Fatalf("Decode(%q) = %x, %v", s, data, decodeErr)
		}
		if appendErr != nil || !bytes.Equal(got, append([]byte{42}, want...)) {
			t.Fatalf("AppendDecode(%q) = %x, %v", s, got, appendErr)
		}
	})
}

func FuzzEncode(f *testing.F) {
	// Around chunk boundaries and at all three ML-DSA signature lengths.
	for _, n := range []int{0, 1, 2, 3, 767, 768, 769, 1535, 1536, 1537, 2420, 3309, 4627} {
		f.Add(bytes.Repeat([]byte{0xfb}, n))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		want := base64.RawURLEncoding.EncodeToString(data)
		if Encode(data) != want {
			t.Fatalf("encoding mismatch at length %d", len(data))
		}
		var dst strings.Builder
		dst.WriteString("header.payload.")
		Write(&dst, data)
		if dst.String() != "header.payload."+want {
			t.Fatalf("append mismatch at length %d", len(data))
		}
	})
}
