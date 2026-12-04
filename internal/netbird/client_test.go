package netbird

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestListPeersUsesTokenAuth(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/peers" {
			t.Fatalf("path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Token test-secret" {
			t.Fatalf("auth header %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"peer-1","name":"cn-01","connected":true,"ipv6":"fd00::1"}]`))
	}))
	defer srv.Close()
	c, err := NewClient(Config{BaseURL: srv.URL, APIToken: "test-secret", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	peers, err := c.ListPeers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].ID != "peer-1" || peers[0].IPv6 != "fd00::1" {
		t.Fatalf("%+v", peers)
	}
}
func TestCreateSetupKeyIsOneOffAndSingleUse(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/setup-keys" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		if r.Method != http.MethodPost {
			t.Errorf("unexpected method %s", r.Method)
		}
		var body SetupKeyRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body.Type != "one-off" || body.UsageLimit != 1 || len(body.AutoGroups) != 1 || body.AutoGroups[0] != "grp-1" {
			t.Errorf("unexpected request body %+v", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"123","name":"approved-cn-01","key":"one-time-key","type":"one-off","valid":true}`))
	}))
	defer srv.Close()
	c, _ := NewClient(Config{BaseURL: srv.URL, APIToken: "x", HTTPClient: srv.Client()})
	key, err := c.CreateOneOffSetupKey(context.Background(), "approved-cn-01", 86400, []string{"grp-1"})
	if err != nil || key.ID != "123" || key.Key != "one-time-key" {
		t.Fatalf("%+v %v", setupKeyFields(key), err)
	}
}
func TestSetupKeyExpiryBounds(t *testing.T) {
	c, _ := NewClient(Config{BaseURL: "https://netbird.example.test", APIToken: "x"})
	if _, err := c.CreateOneOffSetupKey(context.Background(), "test", 3600, []string{"g"}); err == nil {
		t.Fatal("expected too-short expiry rejection")
	}
}
func TestRejectInsecureBaseURL(t *testing.T) {
	if _, err := NewClient(Config{BaseURL: "http://localhost:8080", APIToken: "x"}); err == nil {
		t.Fatal("expected HTTP origin rejected")
	}
}
func TestCrossOriginRedirectRejected(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("redirect target must not receive token") }))
	defer target.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/api/peers", http.StatusFound)
	}))
	defer source.Close()
	c, _ := NewClient(Config{BaseURL: source.URL, APIToken: "secret", HTTPClient: source.Client()})
	if _, err := c.ListPeers(context.Background()); err == nil || !strings.Contains(err.Error(), "cross-origin redirect") {
		t.Fatalf("got %v", err)
	}
}

var errCloseFailed = errors.New("close failed")

// roundTripper lets a test hand the client a response without a server.
type roundTripper struct {
	roundTrip func(*http.Request) (*http.Response, error)
}

func (rt roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return rt.roundTrip(r) }

// closeErrorBody fails on Close, as an HTTP/1.1 body does when it was not read to the end.
type closeErrorBody struct{ io.Reader }

func (closeErrorBody) Close() error { return errCloseFailed }

func TestDeletePeerRejectsIDsThatAreNotPlainIdentifiers(t *testing.T) {
	for i, id := range []string{
		"", " ", ".", "..", "a/b", "a b", "a%20b", "a?x=1", "a#b", `a\b`, "péer", "a\nb", "\x00",
		strings.Repeat("a", 129),
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			var sent atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sent.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer srv.Close()
			c, _ := NewClient(Config{BaseURL: srv.URL, APIToken: "x", HTTPClient: srv.Client()})
			err := c.DeletePeer(context.Background(), id)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("ID %q: expected ErrInvalidConfig, got %v", id, err)
			}
			if sent.Load() != 0 {
				t.Errorf("ID %q reached the server", id)
			}
		})
	}
}

func TestDeletePeerSendsIDAsPlainPathSegment(t *testing.T) {
	for _, id := range []string{"chacbco6lnnbn6cg5s90", "A-Z_a-z0-9", strings.Repeat("a", 128)} {
		t.Run(id, func(t *testing.T) {
			var path, escaped string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path, escaped = r.URL.Path, r.URL.EscapedPath()
				_, _ = w.Write([]byte(`{}`))
			}))
			defer srv.Close()
			c, _ := NewClient(Config{BaseURL: srv.URL, APIToken: "x", HTTPClient: srv.Client()})
			if err := c.DeletePeer(context.Background(), id); err != nil {
				t.Fatal(err)
			}
			if path != "/api/peers/"+id || escaped != "/api/peers/"+id {
				t.Fatalf("server saw %s (escaped %s)", path, escaped)
			}
		})
	}
}

// leakingFormats returns every verb with which operand still shows the secret. These are all
// the verbs that consult String and GoString; %x and %X would show it as hex.
func leakingFormats(operand any, secret string) []string {
	var leaking []string
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
		out := fmt.Sprintf(format, operand)
		if strings.Contains(out, secret) || strings.Contains(strings.ToLower(out), hex.EncodeToString([]byte(secret))) {
			leaking = append(leaking, format)
		}
	}
	return leaking
}

func TestLeakingFormatsNoticesATypeWithoutRedaction(t *testing.T) {
	// Guards the detector itself: each listed verb must be one that prints a secret.
	got := leakingFormats(struct{ Secret string }{"nbp_SECRET"}, "nbp_SECRET")
	if want := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestClientFormattingRedactsToken(t *testing.T) {
	const token = "nbp_SECRET_TOKEN_VALUE"
	c, err := NewClient(Config{BaseURL: "https://netbird.example.test", APIToken: token})
	if err != nil {
		t.Fatal(err)
	}
	for _, operand := range []any{c, *c, struct{ Client *Client }{c}, struct{ Client Client }{*c}} {
		if leaking := leakingFormats(operand, token); len(leaking) != 0 {
			t.Errorf("%T shows the API token with %v", operand, leaking)
		}
	}
	if got := fmt.Sprintf("%v", (*Client)(nil)); got != "<nil>" {
		t.Errorf("nil client formatted as %q", got)
	}
}

func TestConfigFormattingRedactsToken(t *testing.T) {
	const token = "nbp_SECRET_TOKEN_VALUE"
	cfg := Config{BaseURL: "https://netbird.example.test", APIToken: token, HTTPClient: &http.Client{}}
	ptr := &cfg
	for _, operand := range []any{cfg, ptr, *ptr, struct{ Config Config }{cfg}, struct{ Config *Config }{ptr}} {
		if leaking := leakingFormats(operand, token); len(leaking) != 0 {
			t.Errorf("%T shows the API token with %v", operand, leaking)
		}
	}
	want := "netbird.Config(BaseURL=https://netbird.example.test APIToken=redacted HTTPClient=true MaxResponseBytes=0)"
	if got := fmt.Sprintf("%v", cfg); got != want {
		t.Errorf("%%v: got %q", got)
	}
	if got := fmt.Sprintf("%#v", cfg); got != want {
		t.Errorf("%%#v: got %q", got)
	}

	// Credentials in a base URL are rejected by NewClient; they do not belong in a log either.
	for _, tc := range []struct{ raw, want string }{
		{"https://admin:hunter2@netbird.example.test", "netbird.Config(BaseURL=https://netbird.example.test APIToken=redacted HTTPClient=true MaxResponseBytes=0)"},
		{"https://admin:hunter2@netbird.example.test\n", "netbird.Config(BaseURL=<invalid> APIToken=redacted HTTPClient=true MaxResponseBytes=0)"},
	} {
		cfg.BaseURL = tc.raw
		if leaking := leakingFormats(cfg, "hunter2"); len(leaking) != 0 {
			t.Errorf("BaseURL %q shows the password with %v", tc.raw, leaking)
		}
		if got := fmt.Sprintf("%v", cfg); got != tc.want {
			t.Errorf("BaseURL %q: got %q", tc.raw, got)
		}
	}
}

func TestSetupKeyFormattingRedactsPlainKey(t *testing.T) {
	const plainKey = "A616097E-FCF0-48FA-9354-CA4A61142761"
	key := SetupKey{ID: "chacbco6lnnbn6cg5s95", Name: "mrsn-enroll-req-7f3a", Key: plainKey, Type: "one-off", Valid: true, State: "valid"}
	ptr := &key
	for _, operand := range []any{key, ptr, *ptr, []SetupKey{key}, struct{ Key SetupKey }{key}, struct{ Key *SetupKey }{ptr}} {
		if leaking := leakingFormats(operand, plainKey); len(leaking) != 0 {
			t.Errorf("%T shows the plain key with %v", operand, leaking)
		}
	}
	want := `netbird.SetupKey(id=chacbco6lnnbn6cg5s95 name="mrsn-enroll-req-7f3a" type=one-off state=valid)`
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, key); got != want {
			t.Errorf("%s: got %q", format, got)
		}
	}
	// The shape ListSetupKeys returns.
	if got := fmt.Sprintf("%v", []SetupKey{key}); got != "["+want+"]" {
		t.Errorf("a list of keys: got %q", got)
	}
}

func TestNewClientTrimsToken(t *testing.T) {
	// The token that is validated is the token that is stored and sent.
	var auth atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	c, err := NewClient(Config{BaseURL: srv.URL, APIToken: " \tnbp_SECRET_TOKEN_VALUE\r\n", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := auth.Load(); got != "Token nbp_SECRET_TOKEN_VALUE" {
		t.Errorf("the server received %q", got)
	}
	if c.token != "nbp_SECRET_TOKEN_VALUE" {
		t.Errorf("the client stores %q", c.token)
	}
	if _, err := NewClient(Config{BaseURL: srv.URL, APIToken: " \t\r\n"}); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("a token of whitespace only was accepted: %v", err)
	}
}

func TestInjectedHTTPClientGetsDefaultTimeout(t *testing.T) {
	injected := &http.Client{}
	c, err := NewClient(Config{BaseURL: "https://netbird.example.test", APIToken: "x", HTTPClient: injected})
	if err != nil {
		t.Fatal(err)
	}
	if c.http.Timeout != 15*time.Second {
		t.Errorf("timeout = %s, want 15s", c.http.Timeout)
	}
	if injected.Timeout != 0 || injected.CheckRedirect != nil {
		t.Errorf("the caller's client was modified: %+v", injected)
	}

	slow := &http.Client{Timeout: 40 * time.Second}
	c, err = NewClient(Config{BaseURL: "https://netbird.example.test", APIToken: "x", HTTPClient: slow})
	if err != nil {
		t.Fatal(err)
	}
	if c.http.Timeout != 40*time.Second {
		t.Errorf("an explicit timeout was replaced: %s", c.http.Timeout)
	}

	c, err = NewClient(Config{BaseURL: "https://netbird.example.test", APIToken: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if c.http.Timeout != 15*time.Second {
		t.Errorf("default client timeout = %s, want 15s", c.http.Timeout)
	}
}

func TestResponseBodyCloseErrorIsJoinedWithCallError(t *testing.T) {
	c, _ := NewClient(Config{BaseURL: "https://netbird.example.test", APIToken: "x", HTTPClient: &http.Client{
		Transport: roundTripper{roundTrip: func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusBadGateway, Body: closeErrorBody{strings.NewReader(`upstream`)}, Header: http.Header{}}, nil
		}},
	}})
	err := c.DeletePeer(context.Background(), "chacbco6lnnbn6cg5s90")
	if err == nil || !strings.Contains(err.Error(), "HTTP 502") || !errors.Is(err, errCloseFailed) {
		t.Fatalf("expected the call error and the close error, got %v", err)
	}
}

func TestResponseBodyCloseErrorIsDroppedOnSuccess(t *testing.T) {
	// The response was read and decoded. Reporting a failure here would make a caller undo
	// an operation the server has already carried out.
	c, _ := NewClient(Config{BaseURL: "https://netbird.example.test", APIToken: "x", HTTPClient: &http.Client{
		Transport: roundTripper{roundTrip: func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: closeErrorBody{strings.NewReader(`[{"id":"chacbco6lnnbn6cg5s90","name":"cn-01"}]`)}, Header: http.Header{}}, nil
		}},
	}})
	peers, err := c.ListPeers(context.Background())
	if err != nil || len(peers) != 1 || peers[0].ID != "chacbco6lnnbn6cg5s90" {
		t.Fatalf("%+v %v", peers, err)
	}
}

// replayReply is a recorded answer of NetBird v0.84.1 to one request.
type replayReply struct {
	status int
	body   string
}

type sent struct {
	method, path, auth, body string
}

// newReplayClient answers "METHOD PATH" with the given bodies and records what the adapter
// sent. Bodies follow the OpenAPI-generated types at tag v0.84.1 (commit c3cbccc).
func newReplayClient(t *testing.T, replies map[string]replayReply) (*Client, func() []sent) {
	t.Helper()
	var mu sync.Mutex
	var log []sent
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		log = append(log, sent{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), string(body)})
		mu.Unlock()
		reply, ok := replies[r.Method+" "+r.URL.Path]
		if !ok {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			reply = replayReply{http.StatusNotFound, `{"message":"not found","code":404}`}
		}
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		if reply.status != 0 {
			w.WriteHeader(reply.status)
		}
		_, _ = io.WriteString(w, reply.body)
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(Config{BaseURL: srv.URL, APIToken: "test-secret", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return c, func() []sent {
		mu.Lock()
		defer mu.Unlock()
		return append([]sent(nil), log...)
	}
}

func TestBaseURLPathPrefixIsKept(t *testing.T) {
	// A reverse proxy may expose the API below a path prefix.
	var path string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	c, _ := NewClient(Config{BaseURL: srv.URL + "/netbird/", APIToken: "x", HTTPClient: srv.Client()})
	if _, err := c.ListPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if path != "/netbird/api/peers" {
		t.Fatalf("server saw %s", path)
	}
}
