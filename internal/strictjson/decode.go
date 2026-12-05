package strictjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxContainerDepth = 64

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
	if err := rejectDuplicateKeys(scan, nil); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if !allowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// Reject a second value from the bytes that remain. Decoding it into a
	// generic value would allocate for every container in an untrusted tail.
	// Only JSON's own whitespace may follow; Unicode space separators and other
	// control characters make the document invalid.
	for _, b := range data[dec.InputOffset():] {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			return fmt.Errorf("expected exactly one JSON value")
		}
	}
	return nil
}

type pathPart struct {
	key     string
	index   int
	isIndex bool
}

// formatPath is where in the document an error is: the keys and the indexes above it. A key
// that is a plain identifier is written after a dot. Any other is written quoted in brackets:
// a key is whatever the document says, and a damaged one can hold a line break or an escape,
// which would break the line of the message the path is printed in. Quoted, a key with a dot
// in it does not read as two either.
func formatPath(path []pathPart) string {
	var out strings.Builder
	out.WriteByte('$')
	for _, part := range path {
		switch {
		case part.isIndex:
			out.WriteByte('[')
			out.WriteString(strconv.Itoa(part.index))
			out.WriteByte(']')
		case plainKey(part.key):
			out.WriteByte('.')
			out.WriteString(part.key)
		default:
			out.WriteByte('[')
			out.WriteString(strconv.Quote(part.key))
			out.WriteByte(']')
		}
	}
	return out.String()
}

// plainKey says whether a key consists of ASCII letters, digits and underscores, and does not
// start with a digit.
func plainKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
		digit := c >= '0' && c <= '9'
		if !letter && !digit || i == 0 && digit {
			return false
		}
	}
	return true
}

// encoding/json silently accepts repeated keys, including case variants of struct fields.
// Check each object before decoding into the destination.
func rejectDuplicateKeys(dec *json.Decoder, path []pathPart) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if len(path) >= maxContainerDepth {
		return fmt.Errorf("JSON nesting exceeds %d containers at %s", maxContainerDepth, formatPath(path))
	}
	switch delim {
	case '{':
		seen := make(map[string]string)
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			key := tok.(string)
			folded := foldKey(key)
			if prior, ok := seen[folded]; ok {
				if prior == key {
					return fmt.Errorf("duplicate key %q in %s", key, formatPath(path))
				}
				return fmt.Errorf("key %q in %s differs only by case from %q", key, formatPath(path), prior)
			}
			seen[folded] = key
			if err := rejectDuplicateKeys(dec, append(path, pathPart{key: key})); err != nil {
				return err
			}
		}
	case '[':
		for i := 0; dec.More(); i++ {
			if err := rejectDuplicateKeys(dec, append(path, pathPart{index: i, isIndex: true})); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // closing brace or bracket
	return err
}

// Canonicalize each simple-fold orbit, as strings.EqualFold does. Lowercasing
// alone would not detect aliases with different lowercase forms.
func foldKey(key string) string {
	var out []byte
	for _, r := range key {
		if r < utf8.RuneSelf {
			if 'a' <= r && r <= 'z' {
				r -= 'a' - 'A'
			}
		} else {
			for {
				next := unicode.SimpleFold(r)
				if next <= r {
					r = next
					break
				}
				r = next
			}
		}
		out = utf8.AppendRune(out, r)
	}
	return string(out)
}
