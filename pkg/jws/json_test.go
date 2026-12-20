package jws_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/picatz/jose/internal/base64url"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jws"
)

// cookbookJSON is an RFC 7520 §4 vector with JSON serializations. Key is
// one JWK, or a list for §4.8.
type cookbookJSON struct {
	Input struct {
		Payload string          `json:"payload"`
		Key     json.RawMessage `json:"key"`
	} `json:"input"`
	Output struct {
		Compact  string          `json:"compact"`
		JSON     json.RawMessage `json:"json"`
		JSONFlat json.RawMessage `json:"json_flat"`
	} `json:"output"`
}

func cookbookVerifyKey(t *testing.T, value jwk.Key) any {
	t.Helper()
	var (
		key any
		err error
	)
	if value[jwk.KeyType] == jwk.KeyTypeOct {
		key, err = base64url.Decode(value[jwk.K].(string))
	} else {
		key, err = jwk.PublicKey(value)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// RFC 7520 §4.1-4.4 and §4.6-4.8: every JSON and flattened JSON output
// parses and verifies, and §4.8's three signatures each verify with their
// own key.
func TestCookbookJSONSerialization(t *testing.T) {
	files, err := filepath.Glob("testdata/cookbook/4_*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no cookbook vectors: %v", err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var vector cookbookJSON
			if err := json.Unmarshal(raw, &vector); err != nil {
				t.Fatal(err)
			}
			var keys []jwk.Key
			if err := json.Unmarshal(vector.Input.Key, &keys); err != nil {
				var single jwk.Key
				if err := json.Unmarshal(vector.Input.Key, &single); err != nil {
					t.Fatal(err)
				}
				keys = []jwk.Key{single}
			}
			for _, output := range []json.RawMessage{vector.Output.JSON, vector.Output.JSONFlat} {
				if output == nil {
					continue
				}
				parsed, err := jws.ParseJSON(output)
				if err != nil {
					t.Fatalf("ParseJSON: %v", err)
				}
				if string(parsed.Payload) != vector.Input.Payload {
					t.Fatal("payload mismatch")
				}
				if len(parsed.Signatures) != len(keys) {
					t.Fatalf("%d signatures for %d keys", len(parsed.Signatures), len(keys))
				}
				for want, value := range keys {
					got, err := parsed.Verify(cookbookVerifyKey(t, value))
					if err != nil || got != want {
						t.Fatalf("Verify with key %d = %d, %v", want, got, err)
					}
				}
				// Re-serializing keeps the received encodings, so the result
				// still verifies.
				general, err := parsed.General()
				if err != nil {
					t.Fatal(err)
				}
				again, err := jws.ParseJSON(general)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := again.Verify(cookbookVerifyKey(t, keys[0])); err != nil {
					t.Fatalf("re-serialized: %v", err)
				}
				if vector.Output.Compact != "" {
					compact, err := parsed.Compact(0)
					if err != nil || compact != vector.Output.Compact {
						t.Fatalf("Compact(0) = %q, %v; want the cookbook's compact form", compact, err)
					}
				}
			}
		})
	}
}

func TestSignJSONMultipleSigners(t *testing.T) {
	ec, rsaKey, other := mustECDSA(t, elliptic.P256()), mustRSA(t, 2048), mustECDSA(t, elliptic.P256())
	secret := []byte(strings.Repeat("k", 32))
	payload := []byte(`{"iss":"https://issuer.example","rotation":true}`)
	signed, err := jws.SignJSON(payload,
		jws.JSONSigner{Protected: jws.Header{header.Algorithm: jwa.ES256}, Unprotected: jws.Header{header.KeyID: "ec-1"}, Key: opaqueSigner{ec}},
		jws.JSONSigner{Protected: jws.Header{header.Algorithm: jwa.PS256, header.KeyID: "rsa-1"}, Key: rsaKey},
		jws.JSONSigner{Protected: jws.Header{header.Algorithm: jwa.HS256}, Key: secret},
	)
	if err != nil {
		t.Fatal(err)
	}
	general, err := signed.General()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jws.ParseJSON(general)
	if err != nil {
		t.Fatal(err)
	}
	for want, key := range []any{&ec.PublicKey, &rsaKey.PublicKey, secret} {
		if got, err := parsed.Verify(key); err != nil || got != want {
			t.Fatalf("Verify(key %d) = %d, %v", want, got, err)
		}
	}
	if got := parsed.Signatures[0].Header()[header.KeyID]; got != "ec-1" {
		t.Fatalf("unprotected kid = %v", got)
	}
	if _, err := parsed.Verify(&other.PublicKey); !errors.Is(err, jws.ErrNoValidSignature) {
		t.Fatalf("Verify(unrelated key) = %v, want ErrNoValidSignature", err)
	}
	if _, err := parsed.Flattened(); err == nil {
		t.Fatal("Flattened accepted three signatures")
	}
	if _, err := parsed.Compact(0); err == nil {
		t.Fatal("Compact dropped an unprotected header")
	}
	compact, err := parsed.Compact(1)
	if err != nil {
		t.Fatal(err)
	}
	single, err := jws.Parse(compact)
	if err != nil || single.Verify(&rsaKey.PublicKey) != nil {
		t.Fatalf("Compact(1) does not verify: %v", err)
	}

	// Changing the payload breaks every signature.
	var wire map[string]any
	if err := json.Unmarshal(general, &wire); err != nil {
		t.Fatal(err)
	}
	wire["payload"] = mustEncode(t, []byte(`{"iss":"https://attacker.example"}`))
	tampered, _ := json.Marshal(wire)
	forged, err := jws.ParseJSON(tampered)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []any{&ec.PublicKey, &rsaKey.PublicKey, secret} {
		if _, err := forged.Verify(key); !errors.Is(err, jws.ErrNoValidSignature) {
			t.Fatalf("tampered payload verified: %v", err)
		}
	}
}

// ACME (RFC 8555 §6.2) sends flattened JWS with the key or account URL,
// nonce and URL protected, and an empty payload for POST-as-GET.
func TestFlattenedACMEStyle(t *testing.T) {
	key := mustECDSA(t, elliptic.P256())
	public, err := jwk.PublicValue(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{nil, []byte(`{"termsOfServiceAgreed":true}`)} {
		signed, err := jws.SignJSON(payload, jws.JSONSigner{
			Protected: jws.Header{header.Algorithm: jwa.ES256, "jwk": public, "nonce": "6S8IqOGY7eL2lsGoTZYifg", "url": "https://acme.example/new-account"},
			Key:       crypto.Signer(key),
		})
		if err != nil {
			t.Fatal(err)
		}
		flat, err := signed.Flattened()
		if err != nil {
			t.Fatal(err)
		}
		var members map[string]json.RawMessage
		if err := json.Unmarshal(flat, &members); err != nil {
			t.Fatal(err)
		}
		if _, ok := members["signatures"]; ok || members["protected"] == nil || members["payload"] == nil {
			t.Fatalf("not flattened: %s", flat)
		}
		if payload == nil && string(members["payload"]) != `""` {
			t.Fatalf("POST-as-GET payload = %s, want \"\"", members["payload"])
		}
		parsed, err := jws.ParseJSON(flat)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parsed.Verify(&key.PublicKey); err != nil {
			t.Fatal(err)
		}
		if parsed.Signatures[0].Protected["url"] != "https://acme.example/new-account" {
			t.Fatalf("protected url = %v", parsed.Signatures[0].Protected["url"])
		}
	}
}

func TestParseJSONRefusals(t *testing.T) {
	key := mustECDSA(t, elliptic.P256())
	signed, err := jws.SignJSON([]byte("content"), jws.JSONSigner{Protected: jws.Header{header.Algorithm: jwa.ES256}, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	flat, err := signed.Flattened()
	if err != nil {
		t.Fatal(err)
	}
	var good map[string]any
	if err := json.Unmarshal(flat, &good); err != nil {
		t.Fatal(err)
	}
	with := func(edit func(map[string]any)) []byte {
		copy := map[string]any{}
		maps.Copy(copy, good)
		edit(copy)
		out, err := json.Marshal(copy)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	protectedWith := func(h jws.Header) string {
		out, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		return mustEncode(t, out)
	}
	for name, input := range map[string][]byte{
		"not JSON":          []byte("eyJhbGciOiJFUzI1NiJ9.Y29udGVudA.c2ln"),
		"trailing data":     append(append([]byte{}, flat...), []byte(` {}`)...),
		"case variant only": with(func(m map[string]any) { m["Payload"] = m["payload"]; delete(m, "payload") }),
		"null header":       with(func(m map[string]any) { m["header"] = nil }),
		"no payload":        with(func(m map[string]any) { delete(m, "payload") }),
		"no signature":      with(func(m map[string]any) { delete(m, "signature") }),
		"no header":         with(func(m map[string]any) { delete(m, "protected") }),
		"mixed syntax":      with(func(m map[string]any) { m["signatures"] = []any{} }),
		"empty signatures":  []byte(`{"payload":"Y29udGVudA","signatures":[]}`),
		"padded payload":    with(func(m map[string]any) { m["payload"] = "Y29udGVudA==" }),
		"overlapping names": with(func(m map[string]any) { m["header"] = map[string]any{"alg": "ES256"} }),
		"unprotected crit":  with(func(m map[string]any) { m["header"] = map[string]any{"crit": []string{"exp"}} }),
		"protected crit": with(func(m map[string]any) {
			m["protected"] = protectedWith(jws.Header{"alg": "ES256", "crit": []string{"b64"}, "b64": false})
		}),
		"no alg":               with(func(m map[string]any) { m["protected"] = protectedWith(jws.Header{"kid": "1"}) }),
		"alg none":             with(func(m map[string]any) { m["protected"] = protectedWith(jws.Header{"alg": "none"}); m["signature"] = "" }),
		"empty signature":      with(func(m map[string]any) { m["signature"] = "" }),
		"protected not base64": with(func(m map[string]any) { m["protected"] = "!!" }),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := jws.ParseJSON(input); err == nil {
				t.Fatalf("ParseJSON accepted %s", input)
			}
		})
	}
	// RFC 7515 §7.2.1: members that are not understood are ignored.
	extra, err := jws.ParseJSON(with(func(m map[string]any) { m["PAYLOAD"] = map[string]any{"x": 1}; m["Signature"] = false }))
	if err != nil {
		t.Fatalf("ParseJSON with an extra member: %v", err)
	}
	if _, err := extra.Verify(&key.PublicKey); err != nil {
		t.Fatal(err)
	}
	general, err := signed.General()
	if err != nil {
		t.Fatal(err)
	}
	extended := strings.Replace(string(general), `"signature":`, `"Signature":false,"signature":`, 1)
	parsed, err := jws.ParseJSON([]byte(extended))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(&key.PublicKey); err != nil {
		t.Fatal(err)
	}
	if _, err := jws.SignJSON([]byte("x"), jws.JSONSigner{Protected: jws.Header{header.Algorithm: jwa.None}}); err == nil {
		t.Fatal("SignJSON signed with alg none")
	}
	if _, err := jws.SignJSON([]byte("x"), jws.JSONSigner{Unprotected: jws.Header{header.Algorithm: jwa.ES256}, Key: key}); err == nil {
		t.Fatal("SignJSON accepted alg outside the protected header")
	}
	if _, err := jws.SignJSON([]byte("x")); err == nil {
		t.Fatal("SignJSON accepted no signers")
	}
}

// Duplicate member names could make two verifiers read different values,
// so they are refused in every JSON object (RFC 7515 §4).
func TestDuplicateMembersRefused(t *testing.T) {
	duplicateAlg := mustEncode(t, []byte(`{"alg":"none","alg":"ES256"}`))
	if _, err := jws.Parse(duplicateAlg + ".Y29udGVudA.c2ln"); err == nil {
		t.Fatal("Parse accepted a header with two alg members")
	}
	for name, input := range map[string]string{
		"protected header": `{"payload":"Y29udGVudA","protected":"` + duplicateAlg + `","signature":"c2ln"}`,
		"top level":        `{"payload":"Y29udGVudA","payload":"ZXZpbA","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"c2ln"}`,
		"unprotected":      `{"payload":"Y29udGVudA","protected":"eyJhbGciOiJFUzI1NiJ9","header":{"kid":"a","kid":"b"},"signature":"c2ln"}`,
	} {
		if _, err := jws.ParseJSON([]byte(input)); err == nil {
			t.Errorf("%s: ParseJSON accepted duplicate members", name)
		}
	}
}

func TestJSONVerifyCoversCurrentFields(t *testing.T) {
	key := mustECDSA(t, elliptic.P256())
	signed, err := jws.SignJSON([]byte("original"), jws.JSONSigner{Protected: jws.Header{header.Algorithm: jwa.ES256, "purpose": "test"}, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	flat, err := signed.Flattened()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jws.ParseJSON(flat)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(&key.PublicKey, jwa.ES384); !errors.Is(err, jws.ErrNoValidSignature) {
		t.Fatalf("Verify with ES256 outside the allow-list = %v", err)
	}
	if _, err := parsed.Verify(&key.PublicKey, jwa.ES256); err != nil {
		t.Fatal(err)
	}
	parsed.Payload = []byte("changed after parsing")
	if _, err := parsed.Verify(&key.PublicKey); !errors.Is(err, jws.ErrNoValidSignature) {
		t.Fatalf("Verify after changing Payload = %v", err)
	}
	parsed.Payload = []byte("original")
	parsed.Signatures[0].Protected["purpose"] = "other"
	if _, err := parsed.Verify(&key.PublicKey); !errors.Is(err, jws.ErrNoValidSignature) {
		t.Fatalf("Verify after changing Protected = %v", err)
	}

	unprotectedOnly := &jws.JSON{Payload: []byte("x"), Signatures: []jws.JSONSignature{{Unprotected: jws.Header{header.Algorithm: jwa.HS256}, Signature: []byte("sig")}}}
	if _, err := unprotectedOnly.Compact(0); err == nil {
		t.Fatal("Compact accepted a signature without a protected header")
	}
}

func TestParseJSONRefusesInvalidUTF8(t *testing.T) {
	data := []byte("{\"payload\":\"YQ\",\"protected\":\"eyJhbGciOiJFUzI1NiJ9\",\"header\":{\"kid\":\"\xff\"},\"signature\":\"AA\"}")
	if _, err := jws.ParseJSON(data); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("ParseJSON() error = %v, want a UTF-8 refusal", err)
	}
}

// A message with many signatures would make Verify do work for each, so
// ParseJSON refuses more than 16 before any verification.
func TestParseJSONSignatureLimit(t *testing.T) {
	secret := []byte(strings.Repeat("k", 32))
	for _, tc := range []struct {
		n    int
		want error
	}{{16, nil}, {17, jws.ErrFormat}} {
		signers := make([]jws.JSONSigner, tc.n)
		for i := range signers {
			signers[i] = jws.JSONSigner{Protected: jws.Header{header.Algorithm: jwa.HS256}, Key: secret}
		}
		signed, err := jws.SignJSON([]byte("x"), signers...)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := signed.General()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := jws.ParseJSON(wire); !errors.Is(err, tc.want) {
			t.Fatalf("%d signatures: err = %v, want %v", tc.n, err, tc.want)
		}
	}
}

// encoding/base64 skips CR and LF, which would give one token several
// valid strings. Parse must refuse them in every segment.
func TestParseRejectsLineBreaks(t *testing.T) {
	secret := []byte(strings.Repeat("k", 32))
	signed, err := jws.New(jws.Header{header.Algorithm: jwa.HS256}, []byte("payload"), secret)
	if err != nil {
		t.Fatal(err)
	}
	compact := signed.String()
	if _, err := jws.Parse(compact); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(compact, ".")
	for i, ins := range []string{"\n", "\r\n", "\r"} {
		mutated := append([]string(nil), parts...)
		mutated[i] = mutated[i][:2] + ins + mutated[i][2:]
		if _, err := jws.Parse(strings.Join(mutated, ".")); !errors.Is(err, jws.ErrFormat) {
			t.Errorf("segment %d with %q: err = %v, want ErrFormat", i, ins, err)
		}
	}
}

// ECDSA signatures are malleable: (r, s) and (r, n-s) both verify. This
// documents the behavior the package docs warn about; if verification ever
// starts refusing high-s, make that change deliberately and update the docs.
func TestECDSAHighSVerifies(t *testing.T) {
	key := mustECDSA(t, elliptic.P256())
	signed, err := jws.New(jws.Header{header.Algorithm: jwa.ES256}, []byte("payload"), key)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(signed.String(), ".")
	sig, err := base64url.Decode(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature: %d bytes, %v", len(sig), err)
	}
	s := new(big.Int).SetBytes(sig[32:])
	s.Sub(key.Curve.Params().N, s)
	flipped := make([]byte, 64)
	copy(flipped, sig[:32])
	s.FillBytes(flipped[32:])
	variant := strings.Join([]string{parts[0], parts[1], base64url.Encode(flipped)}, ".")
	if variant == signed.String() {
		t.Fatal("variant equals the original")
	}
	parsed, err := jws.Parse(variant)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.Verify(&key.PublicKey); err != nil {
		t.Fatalf("high-s variant: %v", err)
	}
}

// Both serializations must verify the same bytes, even when the protected
// header uses whitespace that re-marshaling would remove.
func TestJSONSigningInput(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	protected := base64url.Encode([]byte(`{ "alg": "Ed25519" }`))
	payload := base64url.Encode([]byte("message"))
	input := protected + "." + payload
	signature := base64url.Encode(ed25519.Sign(private, []byte(input)))
	wire, err := json.Marshal(map[string]string{"protected": protected, "payload": payload, "signature": signature})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jws.ParseJSON(wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(public, jwa.Ed25519); err != nil {
		t.Fatal(err)
	}
	compact, err := parsed.Compact(0)
	if err != nil || compact != input+"."+signature {
		t.Fatalf("Compact() = %q, %v", compact, err)
	}
	sig, err := jws.Parse(compact)
	if err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify(public); err != nil {
		t.Fatal(err)
	}
	parsed.Signatures[0].Protected[header.Algorithm] = jwa.EdDSA
	if _, err := parsed.Verify(public, jwa.EdDSA); !errors.Is(err, jws.ErrNoValidSignature) {
		t.Fatalf("changed alg: %v", err)
	}
}

func TestConcurrentJSONVerify(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	signer := func(k []byte, id string) jws.JSONSigner {
		return jws.JSONSigner{Protected: jws.Header{header.Algorithm: jwa.HS256, header.KeyID: id}, Key: k}
	}
	// Vary the protected segment length across attempts in both directions.
	signed, err := jws.SignJSON([]byte("payload"), signer(make([]byte, 32), "a"), signer(make([]byte, 32), strings.Repeat("b", 256)), signer(key, "c"))
	if err != nil {
		t.Fatal(err)
	}
	for range 8 {
		t.Run("verify", func(t *testing.T) {
			t.Parallel()
			if got, err := signed.Verify(key, jwa.HS256); err != nil || got != 2 {
				t.Fatalf("Verify = %d, %v", got, err)
			}
		})
	}
}
