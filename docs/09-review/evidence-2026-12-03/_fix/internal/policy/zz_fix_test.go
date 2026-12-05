package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// rejectDuplicateKeys walks the JSON token stream and fails on the first object that
// repeats a key. encoding/json itself keeps the last value silently.
func rejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func(path string) error
	walk = func(path string) error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil // scalar value
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := keyTok.(string)
				if seen[key] {
					return fmt.Errorf("duplicate key %q in %s", key, path)
				}
				seen[key] = true
				if err := walk(path + "." + key); err != nil {
					return err
				}
			}
		case '[':
			for i := 0; dec.More(); i++ {
				if err := walk(fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token() // closing } or ]
		return err
	}
	return walk("$")
}

func TestFix_RejectDuplicateKeys(t *testing.T) {
	top := `{"version":1,"default":{"kind":"deny"},"default":{"kind":"direct"},"rules":[]}`
	if err := rejectDuplicateKeys([]byte(top)); err == nil || !strings.Contains(err.Error(), `"default" in $`) {
		t.Fatalf("top-level duplicate: %v", err)
	}
	nested := `{"version":1,"rules":[{"id":"r","effect":"deny","effect":"allow"}]}`
	if err := rejectDuplicateKeys([]byte(nested)); err == nil || !strings.Contains(err.Error(), `"effect" in $.rules[0]`) {
		t.Fatalf("nested duplicate: %v", err)
	}
	// The same key in two different objects is fine.
	if err := rejectDuplicateKeys([]byte(`{"a":{"kind":"x"},"b":{"kind":"y"},"c":[{"kind":1},{"kind":2}]}`)); err != nil {
		t.Fatalf("false positive: %v", err)
	}
	example, err := os.ReadFile("../../examples/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := rejectDuplicateKeys(example); err != nil {
		t.Fatalf("examples/policy.json: %v", err)
	}
}
