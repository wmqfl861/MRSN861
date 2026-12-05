package strictjson

import (
	"strconv"
	"strings"
	"testing"
)

func TestDecodeExtensibleAcceptsUnknownFields(t *testing.T) {
	var dst struct {
		Name string `json:"name"`
	}
	data := []byte(`{"name":"sample","metadata":[{"label":"example","limit":1e400}]}`)
	if err := DecodeExtensible(data, &dst); err != nil || dst.Name != "sample" {
		t.Fatalf("DecodeExtensible: name=%q, error=%v", dst.Name, err)
	}
	if err := Decode(data, &dst); err == nil {
		t.Fatal("Decode accepted an unknown field")
	}
}

func TestDecodeExtensibleRejectsAmbiguousOrTrailingData(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
	}{
		{"duplicate", `{"name":"first","name":"second"}`},
		{"case variant", `{"name":"first","Name":"second"}`},
		{"Unicode case fold", `{"Key":"first","\u212aey":"second"}`},
		{"nested duplicate", `{"metadata":[{"label":1,"label":2}]}`},
		{"trailing value", `{"name":"sample"} []`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dst struct {
				Name string `json:"name"`
			}
			if err := DecodeExtensible([]byte(tc.data), &dst); err == nil {
				t.Fatal("ambiguous or trailing JSON was accepted")
			}
		})
	}
}

func TestDecodeExtensibleBoundsContainerDepth(t *testing.T) {
	var dst any
	for _, depth := range []int{64, 65} {
		data := strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth)
		err := DecodeExtensible([]byte(data), &dst)
		if depth == 64 && err != nil || depth == 65 && (err == nil || !strings.Contains(err.Error(), "nesting")) {
			t.Errorf("nesting depth %d: %v", depth, err)
		}
	}
}

// The path of a duplicate names every key above it, and a key is whatever the document says. A
// damaged document can have one that, read, holds a line break or an escape, and the path is
// printed: the reader of a store refuses such a document on stderr, and the line of the message
// would break there. A key that is a plain identifier is written after a dot, as it always
// was. Any other is written quoted in brackets, which also keeps a key with a dot in it from
// reading as two.
func TestThePathQuotesAKeyThatIsNotAPlainIdentifier(t *testing.T) {
	cases := map[string]struct{ document, want string }{
		"a key that holds a line break": {`{"a\nb":{"x":1,"x":2}}`, `duplicate key "x" in $["a\nb"]`},
		"a key that holds an escape":    {`{"a\u001bb":{"x":1,"x":2}}`, `duplicate key "x" in $["a\x1bb"]`},
		"a key that holds a DEL":        {`{"a\u007fb":{"x":1,"x":2}}`, `duplicate key "x" in $["a\x7fb"]`},
		"a key with a dot in it":        {`{"a.b":{"x":1,"x":2}}`, `duplicate key "x" in $["a.b"]`},
		"a key with a space in it":      {`{"a b":{"x":1,"x":2}}`, `duplicate key "x" in $["a b"]`},
		"a key with a hyphen":           {`{"a-b":{"x":1,"x":2}}`, `duplicate key "x" in $["a-b"]`},
		"a key in another alphabet":     {`{"名前":{"x":1,"x":2}}`, `duplicate key "x" in $["名前"]`},
		"an empty key":                  {`{"":{"x":1,"x":2}}`, `duplicate key "x" in $[""]`},
		"a key that is a number":        {`{"0":{"x":1,"x":2}}`, `duplicate key "x" in $["0"]`},
		"a plain key, under an index":   {`{"list":[{"x":1,"x":2}]}`, `duplicate key "x" in $.list[0]`},
		"an underscored key":            {`{"device_key_fingerprint":{"x":1,"x":2}}`, `duplicate key "x" in $.device_key_fingerprint`},
		"a key that starts with one":    {`{"_x":{"x":1,"x":2}}`, `duplicate key "x" in $._x`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var dst struct {
				Name string `json:"name"`
			}
			err := DecodeExtensible([]byte(tc.document), &dst)
			if err == nil || err.Error() != tc.want {
				t.Errorf("want %q, got %v", tc.want, err)
			}
			for _, r := range err.Error() {
				if !strconv.IsPrint(r) {
					t.Errorf("the message carries %U as it is", r)
				}
			}
		})
	}
}

// The first-value scan is bounded; the trailing-value check must be too. A
// second value must be rejected by inspecting the remaining bytes rather than
// by decoding it into a generic value, which allocates for every container.
func TestDecodeRejectsTrailingValueWithoutDecodingIt(t *testing.T) {
	var dst struct {
		Name string `json:"name"`
	}
	body := `{"name":"sample"} ` + strings.Repeat("[", 60) + strings.Repeat("]", 60)
	allocs := testing.AllocsPerRun(20, func() {
		_ = DecodeExtensible([]byte(body), &dst)
	})
	if allocs > 64 {
		t.Errorf("rejecting a trailing value allocated %.0f objects; it was decoded before rejection", allocs)
	}
	// Whitespace around the single value is not a second value.
	if err := DecodeExtensible([]byte(" {\t\"name\":\"sample\"}\r\n"), &dst); err != nil || dst.Name != "sample" {
		t.Fatalf("surrounding whitespace was refused: name=%q, err=%v", dst.Name, err)
	}
}

// JSON allows exactly four whitespace characters. Other Unicode spaces and
// control characters after a value are invalid, so a response carrying them
// must not be accepted as if it ended cleanly.
func TestDecodeRejectsNonJSONWhitespaceAfterValue(t *testing.T) {
	type decoder func([]byte, any) error
	for name, decode := range map[string]decoder{"Decode": Decode, "DecodeExtensible": DecodeExtensible} {
		for _, tail := range []string{"\v", "\f", "\u0085", "\u00a0", "\u2028", "\x00"} {
			var dst struct {
				Name string `json:"name"`
			}
			if err := decode([]byte(`{"name":"sample"}`+tail), &dst); err == nil {
				t.Errorf("%s accepted trailing byte %q", name, tail)
			}
		}
	}
}
