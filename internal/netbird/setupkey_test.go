package netbird

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// setupKeyFields is SetupKey without its redacting String method. Failure messages print it
// so that they show every field; tests only ever hold fake keys.
type setupKeyFields SetupKey

// keyServer is an in-memory stand-in for the setup-key endpoints. What POST stores and
// what POST answers with are kept apart, like on a real server whose response is lost.
type keyServer struct {
	mu           sync.Mutex
	calls        []string
	stored       []map[string]any
	nextID       int
	postReject   int // 0 means the key is stored; otherwise this status is returned first
	postReply    string
	postStatus   int    // 0 means 200
	listStatus   int    // 0 means 200
	deleteStatus int    // 0 means 200
	afterStore   func() // runs after POST stored the key
	stall        bool   // keeps the POST open until the client gives up on the request
}

func newKeyServer(t *testing.T) (*keyServer, *Client) {
	t.Helper()
	s := &keyServer{}
	srv := httptest.NewTLSServer(s)
	t.Cleanup(srv.Close)
	c, err := NewClient(Config{BaseURL: srv.URL, APIToken: "test-secret", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return s, c
}

func (s *keyServer) error(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"message": msg, "code": status})
}

func (s *keyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, r.Method+" "+r.URL.RequestURI())
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/setup-keys":
		var req SetupKeyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		// net/http watches for the client going away only once the body was read to its end.
		_, _ = io.Copy(io.Discard, r.Body)
		if s.postReject != 0 {
			s.error(w, s.postReject, "invalid auto groups: group not found")
			return
		}
		s.nextID++
		stored := map[string]any{
			"id": fmt.Sprintf("chacbco6lnnbn6cg5s%02d", s.nextID), "key": "A6160****",
			"name": req.Name, "type": req.Type, "expires": "2026-12-05T08:00:00.123456789Z",
			"valid": true, "revoked": false, "state": "valid", "used_times": 0,
			"usage_limit": 1, "auto_groups": req.AutoGroups, "last_used": "0001-01-01T00:00:00Z",
			"updated_at": "2026-12-04T08:00:00.123456789Z", "ephemeral": false,
			"allow_extra_dns_labels": false,
		}
		s.stored = append(s.stored, stored)
		if s.afterStore != nil {
			s.afterStore()
		}
		if s.stall {
			// The server holds the key but has not answered when the client walks away.
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		if s.postStatus != 0 {
			s.error(w, s.postStatus, "failed creating setup key")
			return
		}
		if s.postReply != "" {
			_, _ = io.WriteString(w, s.postReply)
			return
		}
		created := make(map[string]any, len(stored))
		for k, v := range stored {
			created[k] = v
		}
		created["key"] = "A616097E-FCF0-48FA-9354-CA4A61142761" // the plain key is returned once
		_ = json.NewEncoder(w).Encode(created)
	case r.Method == http.MethodGet && r.URL.Path == "/api/setup-keys":
		if s.listStatus != 0 {
			s.error(w, s.listStatus, "no permissions")
			return
		}
		_ = json.NewEncoder(w).Encode(s.stored)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/setup-keys/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/setup-keys/")
		if s.deleteStatus != 0 {
			s.error(w, s.deleteStatus, "failed deleting setup key")
			return
		}
		for i, key := range s.stored {
			if key["id"] == id {
				s.stored = append(s.stored[:i], s.stored[i+1:]...)
			}
		}
		_, _ = io.WriteString(w, "{}")
	default:
		s.error(w, http.StatusNotFound, "not found")
	}
}

func (s *keyServer) requestsTo(method string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, call := range s.calls {
		if strings.HasPrefix(call, method+" ") {
			out = append(out, call)
		}
	}
	return out
}

func (s *keyServer) remaining() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.stored...)
}

func TestCreateSetupKeyAcceptsBothIDEncodings(t *testing.T) {
	// The server type is a string; the documentation example prints a bare number.
	for _, tc := range []struct{ name, id string }{
		{"string", `"id":"2531583362"`},
		{"number", `"id":2531583362`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := newKeyServer(t)
			s.postReply = `{"name":"mrsn-enroll-req-1","key":"A616097E-FCF0-48FA-9354-CA4A61142761","type":"one-off","valid":true,` + tc.id + `}`
			key, err := c.CreateOneOffSetupKey(context.Background(), "mrsn-enroll-req-1", 86400, []string{"chacbco6lnnbn6cg5s91"})
			if err != nil {
				t.Fatalf("create returned an error although the server created the key: %v", err)
			}
			if key.ID != "2531583362" || key.Key != "A616097E-FCF0-48FA-9354-CA4A61142761" {
				t.Fatalf("got %+v", setupKeyFields(key))
			}
			if deletes := s.requestsTo(http.MethodDelete); len(deletes) != 0 {
				t.Fatalf("a successful create must not delete anything: %v", deletes)
			}
		})
	}
}

func TestCreateSetupKeyRollsBackUnusableResponse(t *testing.T) {
	for _, tc := range []struct{ name, reply string }{
		{"truncated body", `{"id":"chacbco6lnnbn6cg5s01","name":"mrsn`},
		{"id is an object", `{"id":{"unexpected":"shape"},"key":"A616097E-FCF0-48FA-9354-CA4A61142761"}`},
		{"id is a bool", `{"id":true,"key":"A616097E-FCF0-48FA-9354-CA4A61142761"}`},
		{"key missing", `{"id":"chacbco6lnnbn6cg5s01","name":"mrsn-enroll-req-1","type":"one-off"}`},
		{"id missing", `{"name":"mrsn-enroll-req-1","key":"A616097E-FCF0-48FA-9354-CA4A61142761","type":"one-off"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := newKeyServer(t)
			s.postReply = tc.reply
			key, err := c.CreateOneOffSetupKey(context.Background(), "mrsn-enroll-req-1", 86400, []string{"chacbco6lnnbn6cg5s91"})
			if err == nil {
				t.Fatal("expected an error")
			}
			if !reflect.DeepEqual(key, SetupKey{}) {
				t.Errorf("an error must return a zero SetupKey, never the plaintext key; got %+v", setupKeyFields(key))
			}
			if deletes := s.requestsTo(http.MethodDelete); len(deletes) != 1 || deletes[0] != "DELETE /api/setup-keys/chacbco6lnnbn6cg5s01" {
				t.Errorf("the key the request left behind was not deleted; deletes=%v", deletes)
			}
			if n := len(s.remaining()); n != 0 {
				t.Errorf("%d setup key(s) still exist on the server", n)
			}
			if !strings.Contains(err.Error(), "deleted") {
				t.Errorf("the error must state that the cleanup succeeded: %v", err)
			}
		})
	}
}

func TestCreateSetupKeyRollsBackAfterRequestFailure(t *testing.T) {
	// A 500 or a lost connection does not prove that the server skipped the key.
	s, c := newKeyServer(t)
	s.postStatus = http.StatusInternalServerError
	_, err := c.CreateOneOffSetupKey(context.Background(), "mrsn-enroll-req-1", 86400, []string{"chacbco6lnnbn6cg5s91"})
	if err == nil {
		t.Fatal("expected an error")
	}
	if deletes := s.requestsTo(http.MethodDelete); len(deletes) != 1 {
		t.Fatalf("a key created before the failure must be deleted; deletes=%v err=%v", deletes, err)
	}
	if !strings.Contains(err.Error(), "HTTP 500") || !strings.Contains(err.Error(), "deleted") {
		t.Fatalf("error must carry the original failure and the cleanup outcome: %v", err)
	}
}

func TestCreateSetupKeyRollsBackAfterCallerCancels(t *testing.T) {
	// NetBird holds the key but has not answered when the caller cancels, so the request
	// fails and the caller's context is dead from then on.
	s, c := newKeyServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.afterStore = cancel
	s.stall = true
	_, err := c.CreateOneOffSetupKey(ctx, "mrsn-enroll-req-1", 86400, []string{"chacbco6lnnbn6cg5s91"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected the cancellation to be reported, got %v", err)
	}
	// The rollback must not depend on the caller's context.
	if deletes := s.requestsTo(http.MethodDelete); len(deletes) != 1 || len(s.remaining()) != 0 {
		t.Fatalf("rollback did not run after the caller cancelled: deletes=%v err=%v", deletes, err)
	}
}

func TestCreateSetupKeyRefusesNameAlreadyInUse(t *testing.T) {
	// Rollback finds the key by name. A second key with that name would make it guess.
	s, c := newKeyServer(t)
	s.stored = []map[string]any{{
		"id": "chacbco6lnnbn6cg5s99", "key": "A6160****", "name": "mrsn-enroll-req-1",
		"type": "one-off", "expires": "2026-12-05T08:00:00Z", "valid": true, "revoked": false,
		"state": "valid", "used_times": 0, "usage_limit": 1, "auto_groups": []string{"chacbco6lnnbn6cg5s91"},
	}}
	_, err := c.CreateOneOffSetupKey(context.Background(), "mrsn-enroll-req-1", 86400, []string{"chacbco6lnnbn6cg5s91"})
	if !errors.Is(err, ErrSetupKeyNameInUse) {
		t.Fatalf("expected the create to be refused with ErrSetupKeyNameInUse, got %v", err)
	}
	if posts := s.requestsTo(http.MethodPost); len(posts) != 0 {
		t.Fatalf("no key must be created while the name is in use; requests=%v", posts)
	}
	if !strings.Contains(err.Error(), "chacbco6lnnbn6cg5s99") {
		t.Fatalf("the error should name the existing key so it can be removed: %v", err)
	}
}

func TestCreateSetupKeyRefusesWhenNameCannotBeVerified(t *testing.T) {
	// Without the list endpoint a later rollback would be blind, so nothing is created.
	s, c := newKeyServer(t)
	s.listStatus = http.StatusForbidden
	_, err := c.CreateOneOffSetupKey(context.Background(), "mrsn-enroll-req-1", 86400, []string{"chacbco6lnnbn6cg5s91"})
	if err == nil {
		t.Fatal("expected the create to be refused")
	}
	if posts := s.requestsTo(http.MethodPost); len(posts) != 0 {
		t.Fatalf("no key must be created when the name cannot be checked; requests=%v", posts)
	}
}

func TestCreateSetupKeyReportsAmbiguousRollback(t *testing.T) {
	// A second key with the same name appeared between the check and the create. Deleting
	// either could remove somebody else's key, and the caller must learn that one is left.
	s, c := newKeyServer(t)
	s.postReply = `{"id":`
	s.afterStore = func() {
		s.stored = append(s.stored, map[string]any{
			"id": "chacbco6lnnbn6cg5s99", "key": "B6160****", "name": "mrsn-enroll-req-1",
			"type": "one-off", "expires": "2026-12-05T08:00:00Z", "valid": true, "revoked": false,
			"state": "valid", "used_times": 0, "usage_limit": 1, "auto_groups": []string{"chacbco6lnnbn6cg5s91"},
		})
	}
	key, err := c.CreateOneOffSetupKey(context.Background(), "mrsn-enroll-req-1", 86400, []string{"chacbco6lnnbn6cg5s91"})
	if !errors.Is(err, ErrSetupKeyCleanup) {
		t.Fatalf("an operator must be alerted that a usable key is left behind, got %v", err)
	}
	if !reflect.DeepEqual(key, SetupKey{}) {
		t.Errorf("got %+v", setupKeyFields(key))
	}
	if deletes := s.requestsTo(http.MethodDelete); len(deletes) != 0 {
		t.Fatalf("no key may be deleted when the name is ambiguous: %v", deletes)
	}
	if n := len(s.remaining()); n != 2 {
		t.Errorf("expected both keys to be left in place, got %d", n)
	}
	if !strings.Contains(err.Error(), "2 setup keys") {
		t.Errorf("the error should say how many keys share the name: %v", err)
	}
}

func TestCreateSetupKeyReportsFailedRollback(t *testing.T) {
	s, c := newKeyServer(t)
	s.postReply = `{"id":`
	s.deleteStatus = http.StatusInternalServerError
	_, err := c.CreateOneOffSetupKey(context.Background(), "mrsn-enroll-req-1", 86400, []string{"chacbco6lnnbn6cg5s91"})
	if !errors.Is(err, ErrSetupKeyCleanup) {
		t.Fatalf("expected ErrSetupKeyCleanup, got %v", err)
	}
	if !strings.Contains(err.Error(), "chacbco6lnnbn6cg5s01") {
		t.Errorf("the error should name the key that is left behind: %v", err)
	}
	if n := len(s.remaining()); n != 1 {
		t.Errorf("the server should still hold the key the error reports, got %d", n)
	}
}

func TestCreateSetupKeyReportsRollbackThatCannotLookUp(t *testing.T) {
	// The name was checked successfully; the listing breaks only for the rollback.
	s, c := newKeyServer(t)
	s.afterStore = func() { s.listStatus = http.StatusForbidden }
	s.postReply = `{"id":`
	_, err := c.CreateOneOffSetupKey(context.Background(), "mrsn-enroll-req-1", 86400, []string{"chacbco6lnnbn6cg5s91"})
	if !errors.Is(err, ErrSetupKeyCleanup) {
		t.Fatalf("expected ErrSetupKeyCleanup, got %v", err)
	}
	if n := len(s.remaining()); n != 1 {
		t.Errorf("expected the key to be left behind, got %d", n)
	}
}

func TestCreateSetupKeyRejectedRequestLeavesNothingToRollBack(t *testing.T) {
	s, c := newKeyServer(t)
	s.postReject = http.StatusUnprocessableEntity
	_, err := c.CreateOneOffSetupKey(context.Background(), "mrsn-enroll-req-1", 86400, []string{"chacbco6lnnbn6cg5s91"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 422") {
		t.Fatalf("expected the server's rejection, got %v", err)
	}
	if errors.Is(err, ErrSetupKeyCleanup) {
		t.Errorf("no key exists, so no cleanup alert is needed: %v", err)
	}
	if !strings.Contains(err.Error(), "no setup key named") {
		t.Errorf("the error should say that the server holds no key: %v", err)
	}
	if deletes := s.requestsTo(http.MethodDelete); len(deletes) != 0 {
		t.Errorf("nothing to delete: %v", deletes)
	}
}

func TestSetupKeyIDUnmarshalJSON(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`"2531583362"`, "2531583362"},
		{`2531583362`, "2531583362"},
		{`"chacbco6lnnbn6cg5s90"`, "chacbco6lnnbn6cg5s90"},
		{`null`, ""},
	} {
		var id SetupKeyID
		if err := json.Unmarshal([]byte(tc.body), &id); err != nil || id != SetupKeyID(tc.want) {
			t.Errorf("%s -> %q, %v", tc.body, id, err)
		}
	}
	for _, body := range []string{`{"id":1}`, `true`, `["a"]`} {
		var id SetupKeyID
		if err := json.Unmarshal([]byte(body), &id); err == nil {
			t.Errorf("%s accepted", body)
		}
	}
}
