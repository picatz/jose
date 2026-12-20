package strictjson

import (
	"bytes"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
)

// Keep the original wire representation of caller-supplied claims and
// headers, including sorted maps, nil slices, struct tags and custom methods.
// Invalid Unicode and duplicate names must never reach the signer.
var wireOptions = json.JoinOptions(jsonv1.DefaultOptionsV1(),
	jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))

// Marshal encodes a JOSE value with deterministic map ordering.
func Marshal(v any) ([]byte, error) {
	return json.Marshal(v, wireOptions)
}

// PreserveNumbers keeps claim numbers as json.Number until verification.
var PreserveNumbers = json.WithUnmarshalers(json.UnmarshalFromFunc(func(dec *jsontext.Decoder, dst *any) error {
	if dec.PeekKind() == '0' {
		*dst = jsonv1.Number("")
	}
	return errors.ErrUnsupported
}))

// Envelope rejects explicit null for the optional fields of a JWS or JWE
// JSON serialization. T is a signature or recipient entry. Unknown fields
// and extension values inside headers retain their usual JSON semantics.
func Envelope[T any]() json.Options {
	return json.WithUnmarshalers(json.JoinUnmarshalers(
		json.UnmarshalFromFunc(nonNull[*string]),
		json.UnmarshalFromFunc(nonNull[map[string]any]),
		json.UnmarshalFromFunc(nonNull[[]T]),
		json.UnmarshalFromFunc(nonNull[T]),
	))
}

func nonNull[T any](dec *jsontext.Decoder, _ *T) error {
	if dec.PeekKind() == 'n' {
		return errors.New("unexpected null")
	}
	return errors.ErrUnsupported
}

const maxDepth = 64

// Unmarshal decodes a single JSON value with at most 64 nested containers.
func Unmarshal(data []byte, dst any, opts ...json.Options) error {
	// Most messages cannot reach the nesting limit. Count delimiters as an
	// upper bound, then use the JSON tokenizer only when necessary.
	if bytes.Count(data, []byte("{"))+bytes.Count(data, []byte("[")) > maxDepth {
		dec := jsontext.NewDecoder(bytes.NewReader(data))
		for {
			_, err := dec.ReadToken()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if dec.StackDepth() > maxDepth {
				return errors.New("JSON nested too deeply")
			}
		}
	}
	return json.Unmarshal(data, dst, opts...)
}

// Object uses json/v2's native representation for untyped JSON objects.
// Reject other top-level kinds before allocating their contents.
func Object(data []byte) (map[string]any, error) {
	if jsontext.Value(data).Kind() != '{' {
		return nil, errors.New("expected a JSON object")
	}
	var value any
	if err := Unmarshal(data, &value); err != nil {
		return nil, err
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("expected a JSON object")
	}
	return obj, nil
}

// MarshalObject uses json/v2's native map[string]any encoder. Passing a
// pointer to the interface lets it dispatch once for the whole object.
func MarshalObject(obj map[string]any) ([]byte, error) {
	var v any = obj
	return json.Marshal(&v, wireOptions)
}
