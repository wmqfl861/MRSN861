package strictjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Decode reads one JSON value, rejecting unknown struct fields and duplicate object keys,
// including keys that differ only by case.
func Decode(data []byte, dst any) error {
	return decode(data, dst, false)
}

// DecodeExtensible allows unknown struct fields in extensible response schemas,
// but still rejects duplicate keys, including case variants.
func DecodeExtensible(data []byte, dst any) error {
	return decode(data, dst, true)
}

func decode(data []byte, dst any, allowUnknown bool) error {
	scan := json.NewDecoder(bytes.NewReader(data))
	scan.UseNumber() // The key scan must not impose a float64 limit on unrelated values.
	if err := rejectDuplicateKeys(scan, "$"); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if !allowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("expected exactly one JSON value")
	}
	return nil
}

// encoding/json silently accepts repeated keys, including case variants of struct fields.
// Check each object before decoding into the destination.
func rejectDuplicateKeys(dec *json.Decoder, path string) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		var keys []string
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			key := tok.(string)
			for _, prior := range keys {
				if prior == key {
					return fmt.Errorf("duplicate key %q in %s", key, path)
				}
				if strings.EqualFold(prior, key) {
					return fmt.Errorf("key %q in %s differs only by case from %q", key, path, prior)
				}
			}
			keys = append(keys, key)
			if err := rejectDuplicateKeys(dec, path+"."+key); err != nil {
				return err
			}
		}
	case '[':
		for i := 0; dec.More(); i++ {
			if err := rejectDuplicateKeys(dec, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // closing brace or bracket
	return err
}
