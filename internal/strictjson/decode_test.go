package strictjson

import "testing"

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
