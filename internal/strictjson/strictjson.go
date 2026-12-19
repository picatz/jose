package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// maxDepth bounds nesting so hostile input cannot exhaust the stack.
const maxDepth = 64

// CheckDuplicates reports an error if data is not a single JSON value or
// if any object in it, at any depth, repeats a member name.
func CheckDuplicates(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := checkValue(decoder, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func checkValue(decoder *json.Decoder, depth int) error {
	if depth > maxDepth {
		return errors.New("JSON nested too deeply")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			name, err := decoder.Token()
			if err != nil {
				return err
			}
			key, _ := name.(string)
			if seen[key] {
				return fmt.Errorf("duplicate member %q", key)
			}
			seen[key] = true
			if err := checkValue(decoder, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := checkValue(decoder, depth+1); err != nil {
				return err
			}
		}
	}
	_, err = decoder.Token() // the closing delimiter
	return err
}

// DecodeFields decodes non-null members into the supplied pointers, matching
// names exactly. Other members are ignored. Call CheckDuplicates once on
// the complete message before decoding it or any of its nested objects.
func DecodeFields(data []byte, fields map[string]any) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	if members == nil {
		return errors.New("expected a JSON object")
	}
	for name, dst := range fields {
		raw, ok := members[name]
		if !ok {
			continue
		}
		if bytes.Equal(raw, []byte("null")) {
			return fmt.Errorf("%q must not be null", name)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("%q: %w", name, err)
		}
	}
	return nil
}
