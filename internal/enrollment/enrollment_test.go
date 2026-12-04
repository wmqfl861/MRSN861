package enrollment

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

func testInput() Input {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return Input{Label: "cn-dynamic-01", Region: "MAINLAND_CHINA", OS: "Ubuntu 24 LTS", DevicePublicKey: key, RequestedRoles: []string{"peer"}, TTL: 10 * time.Minute}
}

func TestFingerprintApproval(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	ticket, err := s.Issue(testInput(), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Approve(ticket.Request.ID, "00", now); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("got %v", err)
	}
	got, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, now)
	if err != nil || got.Status != StatusApproved {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestOneTimeTokenAndHashNotSerialized(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	ticket, err := s.Issue(testInput(), now)
	if err != nil {
		t.Fatal(err)
	}
	if ticket.Request.TokenHash == [32]byte{} {
		t.Fatal("missing token hash")
	}
	b, err := json.Marshal(ticket.Request)
	if err != nil {
		t.Fatal(err)
	}
	if contains(string(b), "TokenHash") {
		t.Fatal("token hash leaked in JSON")
	}
	if _, err = s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, now); err != nil {
		t.Fatal(err)
	}
	got, err := s.Consume(ticket.Request.ID, ticket.Token, "device-uuid", "peer-123", testInput().DevicePublicKey, now)
	if err != nil || got.Status != StatusConsumed {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err = s.Consume(ticket.Request.ID, ticket.Token, "device-uuid", "peer-123", testInput().DevicePublicKey, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
}
func TestWrongDeviceKeyCannotConsume(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	ticket, err := s.Issue(testInput(), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, now); err != nil {
		t.Fatal(err)
	}
	wrong := make([]byte, 32)
	wrong[0] = 99
	if _, err = s.Consume(ticket.Request.ID, ticket.Token, "device", "peer", wrong, now); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("got %v", err)
	}
}
func TestWrongTokenCannotConsume(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	ticket, err := s.Issue(testInput(), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, now); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Consume(ticket.Request.ID, "wrong", "device", "peer", testInput().DevicePublicKey, now); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("got %v", err)
	}
}
func TestExpiry(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	ticket, err := s.Issue(testInput(), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, now.Add(11*time.Minute)); !errors.Is(err, ErrExpired) {
		t.Fatalf("got %v", err)
	}
}
func TestRoles(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	in := testInput()
	in.RequestedRoles = []string{"ROOT"}
	if _, err := s.Issue(in, time.Now()); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("got %v", err)
	}
	in.RequestedRoles = []string{"EGRESS"}
	if _, err := s.Issue(in, time.Now()); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("PEER required: %v", err)
	}
}
func TestRevoke(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	ticket, _ := s.Issue(testInput(), now)
	if _, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, now); err != nil {
		t.Fatal(err)
	}
	got, err := s.Revoke(ticket.Request.ID, now)
	if err != nil || got.Status != StatusRevoked {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestConcurrentConsumeOnlyOneWins(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	ticket, _ := s.Issue(testInput(), now)
	if _, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, now); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	success := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Consume(ticket.Request.ID, ticket.Token, "dev", "peer", testInput().DevicePublicKey, now); err == nil {
				mu.Lock()
				success++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if success != 1 {
		t.Fatalf("success=%d", success)
	}
}
func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestApprovalDoesNotGrantUnapprovedPrivilegedRoles(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	in := testInput()
	in.RequestedRoles = []string{"PEER", "EGRESS", "RELAY"}
	ticket, err := s.Issue(in, now)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(approved.ApprovedRoles) != 1 || approved.ApprovedRoles[0] != "PEER" {
		t.Fatalf("unexpected default grants: %v", approved.ApprovedRoles)
	}
}
func TestAdditionalRoleRequiresExplicitApprovalAndRequest(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	in := testInput()
	in.RequestedRoles = []string{"PEER", "EGRESS"}
	ticket, err := s.Issue(in, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ApproveWithRoles(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, []string{"PEER", "RELAY"}, now); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unrequested role should fail: %v", err)
	}
	approved, err := s.ApproveWithRoles(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, []string{"PEER", "EGRESS"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(approved.ApprovedRoles) != 2 {
		t.Fatalf("expected explicit PEER+EGRESS grants, got %v", approved.ApprovedRoles)
	}
}
func TestApprovalRequiresPeerRole(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	in := testInput()
	in.RequestedRoles = []string{"PEER", "EGRESS"}
	ticket, err := s.Issue(in, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ApproveWithRoles(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, []string{"EGRESS"}, now); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("PEER approval required: %v", err)
	}
}
