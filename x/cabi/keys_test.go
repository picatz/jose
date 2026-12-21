package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

const edKey = `{"kty":"OKP","crv":"Ed25519","kid":"a","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`

func keySet(keys ...string) []byte {
	return []byte(`{"keys":[` + strings.Join(keys, ",") + `]}`)
}

func TestKeyPolicy(t *testing.T) {
	keys, err := parseKeys(keySet(edKey), jwa.Ed25519)
	if err != nil || len(keys) != 1 || keys[0].Algorithm != jwa.Ed25519 {
		t.Fatalf("unpinned key: %v", err)
	}
	var many []string
	for i := range jwt.MaxCandidateKeys + 1 {
		many = append(many, strings.Replace(edKey, `"a"`, fmt.Sprintf(`"%d"`, i), 1))
	}
	if _, err := parseKeys(keySet(many[:jwt.MaxCandidateKeys]...), jwa.Ed25519); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"absent":           []byte("{}"),
		"empty":            keySet(),
		"duplicate id":     keySet(edKey, edKey),
		"missing id":       keySet(strings.Replace(edKey, `"kid":"a",`, "", 1)),
		"invalid use":      keySet(strings.Replace(edKey, "{", `{"use":"enc",`, 1)),
		"too many":         keySet(many...),
		"private":          keySet(strings.Replace(edKey, "{", `{"d":"AA",`, 1)),
		"symmetric":        keySet(edKey, `{"kid":"b","kty":"oct","k":"AA"}`),
		"unsupported":      keySet(edKey, `{"kid":"b","kty":"unknown"}`),
		"duplicate member": keySet(strings.Replace(edKey, "{", `{"kid":"b",`, 1)),
	} {
		if keys, err := parseKeys(raw, jwa.Ed25519); !errors.Is(err, errKeys) || keys != nil {
			t.Errorf("%s returned %d keys, %v", name, len(keys), err)
		}
	}
	if _, err := parseKeys(keySet(edKey), jwa.ES256); !errors.Is(err, errKeys) {
		t.Error("wrong key type accepted")
	}
}

func FuzzKeySet(f *testing.F) {
	f.Add(keySet(edKey))
	f.Add(keySet())
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 65536 {
			t.Skip()
		}
		keys, err := parseKeys(raw, jwa.Ed25519)
		if err != nil {
			return
		}
		if len(keys) == 0 || len(keys) > jwt.MaxCandidateKeys {
			t.Fatal("invalid key count")
		}
		for _, k := range keys {
			if !validText(k.ID) || k.Algorithm != jwa.Ed25519 {
				t.Fatal("unbound key")
			}
		}
	})
}
