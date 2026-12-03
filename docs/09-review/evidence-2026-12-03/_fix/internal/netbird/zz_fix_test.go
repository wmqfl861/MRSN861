package netbird

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"testing"
)

// SetupKeyID accepts both encodings seen for "id": a JSON string (the server's Go type)
// and a bare number (the way the documentation example prints it).
type SetupKeyID string

func (s *SetupKeyID) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*s = SetupKeyID(v)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*s = SetupKeyID(n.String())
	return nil
}

var resourceID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// resourcePath refuses anything that is not a plain identifier, so no escaping is needed
// and "..", "/", "?" or "%" can never reach the URL.
func resourcePath(collection, id string) (string, error) {
	if !resourceID.MatchString(id) {
		return "", fmt.Errorf("%w: invalid %s ID", ErrInvalidConfig, collection)
	}
	return "/api/" + collection + "/" + id, nil
}

func (c *Client) String() string   { return "netbird.Client(" + c.base.Host + ")" }
func (c *Client) GoString() string { return c.String() }

func TestFix_SetupKeyIDDecodesBothForms(t *testing.T) {
	type key struct {
		ID  SetupKeyID `json:"id"`
		Key string     `json:"key"`
	}
	for _, body := range []string{`{"id":"2531583362","key":"k"}`, `{"id":2531583362,"key":"k"}`} {
		var k key
		if err := json.Unmarshal([]byte(body), &k); err != nil || k.ID != "2531583362" {
			t.Fatalf("%s -> %+v %v", body, k, err)
		}
	}
	var k key
	if err := json.Unmarshal([]byte(`{"id":null,"key":"k"}`), &k); err != nil || k.ID != "" {
		t.Fatalf("null -> %+v %v", k, err)
	}
	if err := json.Unmarshal([]byte(`{"id":{"x":1},"key":"k"}`), &k); err == nil {
		t.Fatal("object id accepted")
	}
}

func TestFix_ResourcePath(t *testing.T) {
	for _, bad := range []string{"", "..", "a/b", "a b", "a%20b", "a?x=1", "a#b"} {
		if _, err := resourcePath("peers", bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	p, err := resourcePath("peers", "chacbco6lnnbn6cg5s90")
	if err != nil || p != "/api/peers/chacbco6lnnbn6cg5s90" {
		t.Fatalf("%q %v", p, err)
	}
}

func TestFix_TokenNotPrinted(t *testing.T) {
	c, _ := NewClient(Config{BaseURL: "https://netbird.example.test", APIToken: "nbp_SECRET_TOKEN_VALUE"})
	for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(f, c); bytes.Contains([]byte(out), []byte("SECRET")) {
			t.Fatalf("%s leaks: %s", f, out)
		}
	}
}
