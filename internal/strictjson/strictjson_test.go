package strictjson

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestUnmarshal(t *testing.T) {
	for input, ok := range map[string]bool{
		`{"alg":"ES256","kid":"1"}`:           true,
		`{"a":{"b":1},"c":[{"b":2},{"b":3}]}`: true,
		`[]`:                                  true,
		`{"alg":"none","alg":"ES256"}`:        false,
		`{"jwk":{"kty":"EC","kty":"RSA"}}`:    false,
		`{"x":[{"y":1,"y":2}]}`:               false,
		`{"alg":"ES256"} {}`:                  false,
		`{"alg":`:                             false,
		strings.Repeat("[", 100) + strings.Repeat("]", 100): false,
	} {
		if err := Unmarshal([]byte(input), new(any)); (err == nil) != ok {
			t.Errorf("Unmarshal(%.40q) = %v, want ok=%v", input, err, ok)
		}
	}
}

func TestDepth(t *testing.T) {
	for _, n := range []int{maxDepth, maxDepth + 1} {
		data := strings.Repeat("[", n) + "0" + strings.Repeat("]", n)
		if err := Unmarshal([]byte(data), new(any)); (err == nil) != (n == maxDepth) {
			t.Errorf("depth %d: %v", n, err)
		}
	}
	// Delimiters in strings and sibling containers do not increase depth.
	data := `{"text":"` + strings.Repeat("{", 100) + `","items":[` + strings.Repeat("{},", 100) + `{}]}`
	if err := Unmarshal([]byte(data), new(any)); err != nil {
		t.Fatal(err)
	}
}

func TestStrictWire(t *testing.T) {
	for _, raw := range []string{`{"a":1,"\u0061":2}`, `{"a":"\ud800"}`, "{\"a\":\"\xff\"}"} {
		if err := Unmarshal([]byte(raw), new(any)); err == nil {
			t.Errorf("decoded %q", raw)
		}
		if _, err := Marshal(json.RawMessage(raw)); err == nil {
			t.Errorf("encoded %q", raw)
		}
	}
}

func TestPreserveNumbers(t *testing.T) {
	var obj map[string]any
	if err := Unmarshal([]byte(`{"x":[9007199254740993,1e400]}`), &obj, PreserveNumbers); err != nil {
		t.Fatal(err)
	}
	want := []any{json.Number("9007199254740993"), json.Number("1e400")}
	if !reflect.DeepEqual(obj["x"], want) {
		t.Fatalf("got %#v", obj)
	}
}

// FuzzObject compares native JSON object decoding with decoding into a map.
func FuzzObject(f *testing.F) {
	for _, s := range []string{`{}`, `null`, `[{}]`, `{"x":1,"\u0078":2}`, `{"a":[1,2,{"b":1e400}]}`, `{"aud":["a","b"],"exp":1.25}`, `{} {}`, `{"n":` + strings.Repeat("[", 64) + "0" + strings.Repeat("]", 64) + "}"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var want map[string]any
		valid := Unmarshal(data, &want) == nil && want != nil
		got, err := Object(data)
		if (err == nil) != valid || valid && !reflect.DeepEqual(got, want) {
			t.Fatalf("Object = %v, %v, want %v (valid=%t)", got, err, want, valid)
		}
	})
}

func TestMarshalObject(t *testing.T) {
	type tagged struct {
		ID int `json:"id,string"`
	}
	for _, obj := range []map[string]any{
		nil, {},
		{"z": int64(1<<60 + 1), "a": "<>&\u2028", "\U00010000": true, "\ue000": false},
		{"tag": tagged{42}, "n": json.Number("1.20"), "raw": json.RawMessage(`{"jkt":"key"}`)},
		{"nil": []string(nil), "nested": []any{nil, map[string]any{"float": 1e-7}}},
		{"bad": json.RawMessage(`{"a":1,"a":2}`)},
		{"\xff": 1}, {"bad": "\xff"},
	} {
		checkMarshalObject(t, obj)
	}
}

func checkMarshalObject(t *testing.T, obj map[string]any) {
	t.Helper()
	type named map[string]any
	want, werr := Marshal(named(obj))
	got, err := MarshalObject(obj)
	if (err == nil) != (werr == nil) || err == nil && string(got) != string(want) {
		t.Fatalf("MarshalObject = %q, %v; Marshal = %q, %v", got, err, want, werr)
	}
}

func FuzzMarshalObject(f *testing.F) {
	f.Add("name", "value", 1.25)
	f.Add("alg", "Ed25519", 1e-20)
	f.Fuzz(func(t *testing.T, k, v string, n float64) {
		checkMarshalObject(t, map[string]any{k: v, "nested": []any{n, map[string]any{v: k}}})
	})
}
