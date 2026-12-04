package netbird

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// setupKeyFields bypasses redaction in assertions that only ever hold fake keys.
type setupKeyFields SetupKey

const (
	enrollmentName = "mrsn-enroll-req-1"
	fakePlainKey   = "A616097E-FCF0-48FA-9354-CA4A61142761"
	createdKeyID   = "chacbco6lnnbn6cg5s01"
)

// keyServer is an in-memory stand-in. Storage and the POST reply are separated so the
// fixture can report failures before or after the key is visible.
type keyServer struct {
	mu           sync.Mutex
	calls        []string
	stored       []map[string]any
	postReject   int // this status is returned before storing any key
	postReply    string
	postStatus   int // this status is returned after storing the key
	listStatus   int
	deleteStatus int
	afterStore   func(*keyServer, map[string]any)
	afterList    func(*keyServer)
	changeReply  func(map[string]any)
	stall        bool // keeps the POST open until the client gives up
}

func newKeyServer(t *testing.T, s *keyServer) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(s)
	t.Cleanup(srv.Close)
	c, err := NewClient(Config{BaseURL: srv.URL, APIToken: "test-secret", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func keyFixture(id, name string, groups []string) map[string]any {
	return map[string]any{
		"id": id, "key": "A6160****", "name": name, "type": "one-off", "usage_limit": 1,
		"expires": "2026-12-05T08:00:00.123456789Z", "updated_at": "2026-12-04T08:00:00.123456789Z",
		"valid": true, "revoked": false, "state": "valid", "used_times": 0, "auto_groups": groups,
		"last_used": "0001-01-01T00:00:00Z", "ephemeral": false, "allow_extra_dns_labels": false,
	}
}

func keyFixtureError(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"message": msg, "code": status})
}

func (s *keyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, r.Method+" "+r.URL.RequestURI())
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	const collection = "/api/setup-keys"
	switch {
	case r.Method == http.MethodPost && r.URL.Path == collection:
		var req SetupKeyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		// net/http watches for the client going away only once the body was read to its end.
		_, _ = io.Copy(io.Discard, r.Body)
		if s.postReject != 0 {
			keyFixtureError(w, s.postReject, "request not accepted")
			return
		}
		stored := keyFixture(createdKeyID, req.Name, req.AutoGroups)
		s.stored = append(s.stored, stored)
		if s.afterStore != nil {
			s.afterStore(s, stored)
		}
		if s.stall {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		if s.postStatus != 0 {
			keyFixtureError(w, s.postStatus, "failed creating setup key")
			return
		}
		if s.postReply != "" {
			_, _ = io.WriteString(w, s.postReply)
			return
		}
		created := maps.Clone(stored)
		created["key"] = fakePlainKey
		if s.changeReply != nil {
			s.changeReply(created)
		}
		_ = json.NewEncoder(w).Encode(created)
	case r.Method == http.MethodGet && r.URL.Path == collection:
		if s.listStatus != 0 {
			keyFixtureError(w, s.listStatus, "no permissions")
			return
		}
		if len(s.stored) == 0 {
			_, _ = io.WriteString(w, `[]`)
			return
		}
		_ = json.NewEncoder(w).Encode(s.stored)
		if s.afterList != nil {
			s.afterList(s)
		}
	case strings.HasPrefix(r.URL.Path, collection+"/"):
		id := strings.TrimPrefix(r.URL.Path, collection+"/")
		for i, key := range s.stored {
			if key["id"] != id {
				continue
			}
			switch {
			case r.Method == http.MethodGet:
				_ = json.NewEncoder(w).Encode(key)
			case r.Method == http.MethodDelete && s.deleteStatus != 0:
				keyFixtureError(w, s.deleteStatus, "failed deleting setup key")
			case r.Method == http.MethodDelete:
				s.stored = append(s.stored[:i], s.stored[i+1:]...)
				_, _ = io.WriteString(w, "{}")
			}
			return
		}
		keyFixtureError(w, http.StatusNotFound, "setup key: "+strings.ToLower(id)+" not found")
	default:
		keyFixtureError(w, http.StatusNotFound, "not found")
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
	for _, tc := range []struct {
		name string
		id   any
	}{
		{"string", "2531583362"},
		{"number", json.Number("2531583362")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &keyServer{
				afterStore:  func(_ *keyServer, key map[string]any) { key["id"] = "2531583362" },
				changeReply: func(key map[string]any) { key["id"] = tc.id },
			}
			c := newKeyServer(t, s)
			key, err := c.CreateOneOffSetupKey(context.Background(), enrollmentName, 86400, []string{adminsGroupID})
			if err != nil || key.ID != "2531583362" || key.Key != fakePlainKey {
				t.Fatalf("create = %+v, %v", setupKeyFields(key), err)
			}
			// Deliberate serialization for delivery still includes the new key.
			wire, err := json.Marshal(key)
			if err != nil || !strings.Contains(string(wire), fakePlainKey) {
				t.Fatalf("key delivery JSON = %s, %v", wire, err)
			}
			if deletes := s.requestsTo(http.MethodDelete); len(deletes) != 0 {
				t.Fatalf("a successful create must not delete anything: %v", deletes)
			}
		})
	}
}

func TestCreateSetupKeyKeepsInconclusiveOwnershipForReconciliation(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    *keyServer
	}{
		{"different POST ID", &keyServer{changeReply: func(key map[string]any) { key["id"] = "other-fixture-id" }}},
		{"different POST ID with unusable key", &keyServer{changeReply: func(key map[string]any) {
			key["id"], key["key"] = "other-fixture-id", ""
		}}},
		{"inventory unavailable", &keyServer{afterStore: func(s *keyServer, _ map[string]any) {
			s.listStatus = http.StatusServiceUnavailable
		}}},
		{"no exact name in inventory", &keyServer{afterStore: func(s *keyServer, key map[string]any) {
			s.stored = []map[string]any{keyFixture(createdKeyID, key["name"].(string)+"-other", []string{adminsGroupID})}
		}}},
		{"duplicate exact names", &keyServer{afterStore: func(s *keyServer, key map[string]any) {
			s.stored = append(s.stored, keyFixture("other-fixture-id", key["name"].(string), []string{adminsGroupID}))
		}}},
		{"case-variant inventory field", &keyServer{
			afterStore:  func(_ *keyServer, key map[string]any) { key["ID"] = key["id"] },
			changeReply: func(key map[string]any) { delete(key, "ID") },
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempt, err := PrepareOneOffSetupKey(enrollmentName, 86400, []string{adminsGroupID})
			if err != nil {
				t.Fatal(err)
			}
			c := newKeyServer(t, tc.s)
			key, err := c.CreateOneOffSetupKeyAttempt(context.Background(), attempt)
			var unknown *SetupKeyOutcomeUnknownError
			if !errors.Is(err, ErrSetupKeyCleanup) || !errors.As(err, &unknown) || unknown.AttemptName() != attempt.Name() {
				t.Errorf("want unknown for the prepared attempt, got %v", err)
			}
			if !reflect.DeepEqual(key, SetupKey{}) || (err != nil && strings.Contains(err.Error(), fakePlainKey)) {
				t.Error("inconclusive create must not disclose a key")
			}
			if got := tc.s.requestsTo(http.MethodDelete); len(got) != 0 {
				t.Errorf("inconclusive ownership must not cause deletion: %v", got)
			}
			if got := tc.s.requestsTo(http.MethodGet); len(got) != 2 {
				t.Errorf("want preflight and one independent inventory check, got %v", got)
			}
		})
	}
}

func TestCreateSetupKeyStopsCleanupWhenConfirmedIdentityChanges(t *testing.T) {
	attempt, err := PrepareOneOffSetupKey(enrollmentName, 86400, []string{adminsGroupID})
	if err != nil {
		t.Fatal(err)
	}
	s := &keyServer{
		changeReply: func(key map[string]any) { key["key"] = "" },
		afterList:   func(s *keyServer) { s.stored[0]["id"] = "different-fixture-id" },
	}
	key, err := newKeyServer(t, s).CreateOneOffSetupKeyAttempt(context.Background(), attempt)
	var unknown *SetupKeyOutcomeUnknownError
	if !reflect.DeepEqual(key, SetupKey{}) || !errors.As(err, &unknown) || unknown.AttemptName() != attempt.Name() {
		t.Fatalf("expected no key and an unknown outcome for the same attempt, got %v", err)
	}
	if deletes := s.requestsTo(http.MethodDelete); len(deletes) != 0 {
		t.Fatalf("identity changed; cleanup must not select a replacement: %v", deletes)
	}
}

func TestCreateSetupKeyRejectsAmbiguousPOSTFields(t *testing.T) {
	s := &keyServer{changeReply: func(key map[string]any) { key["Valid"] = key["valid"] }}
	c := newKeyServer(t, s)
	key, err := c.CreateOneOffSetupKey(context.Background(), enrollmentName, 86400, []string{adminsGroupID})
	if err == nil || !reflect.DeepEqual(key, SetupKey{}) {
		t.Error("ambiguous create report must not deliver a key")
	}
}

func TestCreateSetupKeyRollsBackUnusableResponse(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		value       any // nil omits the field
	}{
		{"missing ID", "id", nil},
		{"unusable ID", "id", "not a resource ID"},
		{"wrong attempt", "name", enrollmentName},
		{"missing secret", "key", nil},
		{"masked secret", "key", "A6160****"},
		{"reusable", "type", "reusable"},
		{"wrong limit", "usage_limit", 2},
		{"wrong group", "auto_groups", []string{serversGroupID}},
		{"extra group", "auto_groups", []string{adminsGroupID, serversGroupID}},
		{"duplicate group", "auto_groups", []string{adminsGroupID, adminsGroupID}},
		{"missing ephemeral", "ephemeral", nil},
		{"ephemeral", "ephemeral", true},
		{"extra DNS labels", "allow_extra_dns_labels", true},
		{"revoked", "revoked", true},
		{"already used", "used_times", 1},
		{"not valid", "valid", false},
		{"missing expiry", "expires", nil},
		{"longer expiry", "expires", "2026-12-06T08:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &keyServer{changeReply: func(key map[string]any) {
				if tc.value == nil {
					delete(key, tc.field)
				} else {
					key[tc.field] = tc.value
				}
			}}
			c := newKeyServer(t, s)
			key, err := c.CreateOneOffSetupKey(context.Background(), enrollmentName, 86400, []string{adminsGroupID})
			if err == nil || errors.Is(err, ErrSetupKeyCleanup) || strings.Contains(err.Error(), fakePlainKey) {
				t.Fatalf("want a compensated, redacted failure, got %v", err)
			}
			if !reflect.DeepEqual(key, SetupKey{}) {
				t.Errorf("failed create returned %+v", setupKeyFields(key))
			}
			if deletes := s.requestsTo(http.MethodDelete); !reflect.DeepEqual(deletes, []string{"DELETE /api/setup-keys/" + createdKeyID}) || len(s.remaining()) != 0 {
				t.Errorf("only the key verified by the exact attempt may be deleted; deletes=%v", deletes)
			}
		})
	}
}

func TestCreateSetupKeyCompensatesWhenPOSTFailsAfterCommit(t *testing.T) {
	for _, s := range []*keyServer{{postStatus: http.StatusInternalServerError}, {postReply: `{"id":`}} {
		c := newKeyServer(t, s)
		_, err := c.CreateOneOffSetupKey(context.Background(), enrollmentName, 86400, []string{adminsGroupID})
		if err == nil || errors.Is(err, ErrSetupKeyCleanup) || len(s.requestsTo(http.MethodDelete)) != 1 || len(s.remaining()) != 0 {
			t.Fatalf("the key created before the failure must be reconciled: %v", err)
		}
	}
}

func TestCreateSetupKeyRollsBackAfterCallerCancels(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &keyServer{stall: true, afterStore: func(*keyServer, map[string]any) { cancel() }}
	c := newKeyServer(t, s)
	_, err := c.CreateOneOffSetupKey(ctx, enrollmentName, 86400, []string{adminsGroupID})
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrSetupKeyCleanup) {
		t.Fatalf("expected a compensated cancellation, got %v", err)
	}
	if deletes := s.requestsTo(http.MethodDelete); len(deletes) != 1 || len(s.remaining()) != 0 {
		t.Fatalf("rollback did not run after the caller cancelled: deletes=%v err=%v", deletes, err)
	}
}

func TestCreateSetupKeyRefusesNameAlreadyInUse(t *testing.T) {
	s := &keyServer{stored: []map[string]any{keyFixture("existing-key", enrollmentName, []string{adminsGroupID})}}
	c := newKeyServer(t, s)
	_, err := c.CreateOneOffSetupKey(context.Background(), enrollmentName, 86400, []string{adminsGroupID})
	if !errors.Is(err, ErrSetupKeyNameInUse) || len(s.requestsTo(http.MethodPost)) != 0 || len(s.requestsTo(http.MethodDelete)) != 0 {
		t.Fatalf("an existing name should stop creation without deleting anything: %v", err)
	}
}

func TestCreateSetupKeyRefusesWhenInventoryCannotBeRead(t *testing.T) {
	s := &keyServer{listStatus: http.StatusForbidden}
	c := newKeyServer(t, s)
	_, err := c.CreateOneOffSetupKey(context.Background(), enrollmentName, 86400, []string{adminsGroupID})
	if err == nil || errors.Is(err, ErrSetupKeyCleanup) || len(s.requestsTo(http.MethodPost)) != 0 {
		t.Fatalf("no key must be created when inventory cannot be read: %v", err)
	}
}

func TestCreateSetupKeyCompensationRequiresUniqueExactAttempt(t *testing.T) {
	for _, tc := range []struct {
		name          string
		otherName     func(string) string
		wantRemaining int
	}{
		{"legacy logical name", func(string) string { return enrollmentName }, 1},
		{"similar attempt name", func(attempt string) string { return attempt + "-other" }, 1},
		{"duplicate exact attempt", func(attempt string) string { return attempt }, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &keyServer{postReply: `{"id":`, afterStore: func(s *keyServer, key map[string]any) {
				s.stored = append(s.stored, keyFixture("other-key", tc.otherName(key["name"].(string)), []string{adminsGroupID}))
			}}
			c := newKeyServer(t, s)
			key, err := c.CreateOneOffSetupKey(context.Background(), enrollmentName, 86400, []string{adminsGroupID})
			if err == nil || !reflect.DeepEqual(key, SetupKey{}) || errors.Is(err, ErrSetupKeyCleanup) != (tc.wantRemaining == 2) {
				t.Fatalf("wrong cleanup outcome: %+v, %v", setupKeyFields(key), err)
			}
			if remaining := s.remaining(); len(remaining) != tc.wantRemaining || remaining[len(remaining)-1]["id"] != "other-key" {
				t.Errorf("unexpected remaining inventory: %v", remaining)
			}
			if deletes := s.requestsTo(http.MethodDelete); len(deletes) != 2-tc.wantRemaining {
				t.Errorf("unexpected deletion: %v", deletes)
			}
		})
	}
}

func TestCreateSetupKeyCannotCompensateAnotherConcurrentAttempt(t *testing.T) {
	// The first list for each call observes an empty inventory. The other POST then
	// completes while the failing POST returns an error without creating anything.
	const otherID = "other-key"
	var reads, deletes atomic.Int32
	bothPreflights := make(chan struct{})
	otherCommitted := make(chan struct{})
	var other map[string]any // published by closing otherCommitted
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	await := func(ch <-chan struct{}) error {
		select {
		case <-ch:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	response := func(status int, body any) (*http.Response, error) {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
	}
	c, err := NewClient(Config{BaseURL: "https://fixture.example.test", APIToken: "fixture-token", HTTPClient: &http.Client{
		Transport: roundTripper{roundTrip: func(r *http.Request) (*http.Response, error) {
			switch r.Method {
			case http.MethodGet:
				switch reads.Add(1) {
				case 1:
					if err := await(bothPreflights); err != nil {
						return nil, err
					}
					return response(http.StatusOK, []map[string]any{})
				case 2:
					close(bothPreflights)
					return response(http.StatusOK, []map[string]any{})
				default:
					return response(http.StatusOK, []map[string]any{other})
				}
			case http.MethodPost:
				defer r.Body.Close()
				var req SetupKeyRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					return nil, err
				}
				if req.AutoGroups[0] == adminsGroupID {
					if err := await(otherCommitted); err != nil {
						return nil, err
					}
					return response(http.StatusInternalServerError, struct{}{})
				}
				other = keyFixture(otherID, req.Name, req.AutoGroups)
				close(otherCommitted)
				created := maps.Clone(other)
				created["key"] = fakePlainKey
				return response(http.StatusOK, created)
			case http.MethodDelete:
				deletes.Add(1)
			}
			return nil, errors.New("unexpected fixture request")
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	success := make(chan error, 1)
	go func() {
		key, err := c.CreateOneOffSetupKey(ctx, enrollmentName, 86400, []string{serversGroupID})
		if err == nil && (key.ID != otherID || key.Key != fakePlainKey) {
			err = errors.New("successful attempt did not return its key")
		}
		success <- err
	}()
	_, failedErr := c.CreateOneOffSetupKey(ctx, enrollmentName, 86400, []string{adminsGroupID})
	if err := <-success; err != nil {
		t.Fatalf("other attempt did not finish: %v", err)
	}
	if !errors.Is(failedErr, ErrSetupKeyCleanup) || reads.Load() != 4 || deletes.Load() != 0 {
		t.Fatalf("failed POST result=%v, GETs=%d, DELETEs=%d", failedErr, reads.Load(), deletes.Load())
	}
}

func TestCreateSetupKeyReportsUnconfirmedResults(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    *keyServer
	}{
		{"POST rejected but absence not proved", &keyServer{postReject: http.StatusUnprocessableEntity}},
		{"delete rejected", &keyServer{postReply: `{"id":`, deleteStatus: http.StatusInternalServerError}},
		{"inventory unreadable", &keyServer{postReply: `{"id":`, afterStore: func(s *keyServer, _ map[string]any) { s.listStatus = http.StatusForbidden }}},
		{"inventory missing ID", &keyServer{postReply: `{"id":`, afterStore: func(_ *keyServer, key map[string]any) { delete(key, "id") }}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newKeyServer(t, tc.s)
			key, err := c.CreateOneOffSetupKey(context.Background(), enrollmentName, 86400, []string{adminsGroupID})
			if !errors.Is(err, ErrSetupKeyCleanup) || !reflect.DeepEqual(key, SetupKey{}) {
				t.Fatalf("expected an unknown outcome and no secret, got %+v, %v", setupKeyFields(key), err)
			}
		})
	}
}

func TestCreateSetupKeyEmptyLookupAfterCancellationDoesNotProveNonCommit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var name string
	var lookedUpAfterPOST bool
	var lateCommit bool
	client, err := NewClient(Config{BaseURL: "https://fixture.example.test", APIToken: "fixture-token", HTTPClient: &http.Client{
		Transport: roundTripper{roundTrip: func(r *http.Request) (*http.Response, error) {
			switch r.Method {
			case http.MethodPost:
				var req SetupKeyRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Fatal(err)
				}
				_ = r.Body.Close()
				name = req.Name
				cancel()
				return nil, context.Canceled
			case http.MethodGet:
				if lateCommit {
					body, _ := json.Marshal([]any{keyFixture(createdKeyID, name, []string{adminsGroupID})})
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
				}
				lookedUpAfterPOST = name != ""
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`[]`))}, nil
			default:
				t.Fatalf("unexpected mutation request: %s", r.Method)
				return nil, errors.New("unexpected request")
			}
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := client.CreateOneOffSetupKey(ctx, enrollmentName, 86400, []string{adminsGroupID})
	var unknown *SetupKeyOutcomeUnknownError
	if !lookedUpAfterPOST || !errors.Is(err, context.Canceled) || !errors.Is(err, ErrSetupKeyCleanup) || !errors.As(err, &unknown) || !reflect.DeepEqual(key, SetupKey{}) {
		t.Fatalf("expected an unknown outcome after an empty lookup: lookup=%t key=%+v err=%v", lookedUpAfterPOST, setupKeyFields(key), err)
	}
	if unknown.AttemptName() == enrollmentName || unknown.AttemptName() != name || !strings.Contains(err.Error(), name) {
		t.Fatalf("error lacks the exact attempt identity: %v", err)
	}
	lateCommit = true
	keys, err := client.ListSetupKeys(context.Background())
	if err != nil || len(keys) != 1 || keys[0].Name != unknown.AttemptName() {
		t.Fatalf("late commit not found by its attempted name: %+v, %v", keys, err)
	}
}

func TestPreparedAttemptNamesAreUniqueAndSingleSubmit(t *testing.T) {
	first, err := PrepareOneOffSetupKey(enrollmentName, 86400, []string{adminsGroupID})
	if err != nil {
		t.Fatal(err)
	}
	second, err := PrepareOneOffSetupKey(enrollmentName, 86400, []string{adminsGroupID})
	if err != nil {
		t.Fatal(err)
	}
	if first.Name() == "" || first.Name() == second.Name() || strings.Contains(first.Name(), enrollmentName) {
		t.Fatal("each attempt must have a different, opaque wire name")
	}
	s := &keyServer{postReject: http.StatusUnprocessableEntity}
	c := newKeyServer(t, s)
	copyOfFirst := first
	if _, err := c.CreateOneOffSetupKeyAttempt(context.Background(), first); !errors.Is(err, ErrSetupKeyCleanup) {
		t.Fatalf("expected an unknown first POST result: %v", err)
	}
	if _, err := c.CreateOneOffSetupKeyAttempt(context.Background(), copyOfFirst); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("reusing the same attempt must fail: %v", err)
	}
	if posts := s.requestsTo(http.MethodPost); len(posts) != 1 {
		t.Errorf("got %v, want exactly one POST", posts)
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
	for _, body := range []string{`{"id":1}`, `true`, `["a"]`, `-1`, `1.5`, `1e3`} {
		var id SetupKeyID
		if err := json.Unmarshal([]byte(body), &id); err == nil {
			t.Errorf("%s accepted", body)
		}
	}
}
