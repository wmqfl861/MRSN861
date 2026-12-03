package netbird

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
		if r.Method != http.MethodPost || r.URL.Path != "/api/setup-keys" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		var body SetupKeyRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Type != "one-off" || body.UsageLimit != 1 || len(body.AutoGroups) != 1 || body.AutoGroups[0] != "grp-1" {
			t.Fatalf("%+v", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":123,"name":"approved-cn-01","key":"one-time-key","type":"one-off","valid":true}`))
	}))
	defer srv.Close()
	c, _ := NewClient(Config{BaseURL: srv.URL, APIToken: "x", HTTPClient: srv.Client()})
	key, err := c.CreateOneOffSetupKey(context.Background(), "approved-cn-01", 86400, []string{"grp-1"})
	if err != nil || key.ID != 123 || key.Key != "one-time-key" {
		t.Fatalf("%+v %v", key, err)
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
