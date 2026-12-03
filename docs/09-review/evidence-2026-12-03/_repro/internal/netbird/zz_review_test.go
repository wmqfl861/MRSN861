package netbird

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// If the server answers with "id" as a JSON string, decoding fails AFTER the key exists.
func TestReview_SetupKeyStringIDLeavesOrphanKey(t *testing.T) {
	var created, deleted int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			atomic.AddInt32(&created, 1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"2531583362","name":"approved-cn-01","key":"A616097E-FCF0-48FA-9354-CA4A61142761","type":"one-off","valid":true}`))
		case http.MethodDelete:
			atomic.AddInt32(&deleted, 1)
		}
	}))
	defer srv.Close()
	c, _ := NewClient(Config{BaseURL: srv.URL, APIToken: "x", HTTPClient: srv.Client()})
	key, err := c.CreateOneOffSetupKey(context.Background(), "approved-cn-01", 86400, []string{"grp-1"})
	t.Logf("returned key=%+v err=%v ; keys created on server=%d deleted=%d", key, err, created, deleted)
	if err != nil && created == 1 && deleted == 0 {
		t.Errorf("call failed but a live setup key now exists on the server and nothing revoked it")
	}
}

func TestReview_PeerIDWithSpecialCharsIsDoubleEncoded(t *testing.T) {
	var seen string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.URL.EscapedPath()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c, _ := NewClient(Config{BaseURL: srv.URL, APIToken: "x", HTTPClient: srv.Client()})
	err := c.DeletePeer(context.Background(), "peer id")
	t.Logf("DeletePeer(%q) -> server saw path %q err=%v", "peer id", seen, err)
	if seen != "/api/peers/peer%20id" {
		t.Errorf("expected /api/peers/peer%%20id, server saw %s", seen)
	}
	err = c.DeletePeer(context.Background(), "..")
	t.Logf("DeletePeer(%q) -> server saw path %q err=%v", "..", seen, err)
}

func TestReview_TokenPrintedByFormatting(t *testing.T) {
	c, _ := NewClient(Config{BaseURL: "https://netbird.example.test", APIToken: "nbp_SECRET_TOKEN_VALUE"})
	dump := fmt.Sprintf("%+v", c)
	if strings.Contains(dump, "nbp_SECRET_TOKEN_VALUE") {
		t.Errorf("fmt %%+v of the client prints the API token: %.80s...", dump)
	}
}

func TestReview_InjectedClientWithoutTimeoutIsKeptAsIs(t *testing.T) {
	c, _ := NewClient(Config{BaseURL: "https://netbird.example.test", APIToken: "x", HTTPClient: &http.Client{}})
	t.Logf("effective timeout when the caller injects a client: %s", c.http.Timeout)
	if c.http.Timeout == 0 {
		t.Errorf("no default timeout is applied to an injected HTTP client")
	}
}
