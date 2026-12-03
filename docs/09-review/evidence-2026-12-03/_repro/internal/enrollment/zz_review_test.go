package enrollment

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// Everything Consume needs is the bearer token plus the device PUBLIC key.
// Nothing proves that the caller holds the matching private key.
func TestReview_ConsumeNeedsNoProofOfPossession(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	in := testInput()
	ticket, err := s.Issue(in, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, now); err != nil {
		t.Fatal(err)
	}
	// "Attacker": saw the token in transit and knows the public key (it is public).
	publicKeyOnly := append([]byte(nil), in.DevicePublicKey...)
	got, err := s.Consume(ticket.Request.ID, ticket.Token, "attacker-device", "attacker-peer", publicKeyOnly, now)
	t.Logf("consume with token + public key only: status=%s device=%s peer=%s err=%v", got.Status, got.DeviceID, got.SubstratePeerID, err)
	if err == nil {
		t.Errorf("token + public key was enough to consume the enrollment; no private-key proof was required")
	}
}

func TestReview_ApprovedRequestNeverLeavesApprovedAfterExpiry(t *testing.T) {
	store := NewMemoryStore()
	s, _ := NewService(store)
	now := time.Now()
	ticket, _ := s.Issue(testInput(), now)
	if _, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, now); err != nil {
		t.Fatal(err)
	}
	late := now.Add(11 * time.Minute)
	_, err := s.Consume(ticket.Request.ID, ticket.Token, "dev", "peer", testInput().DevicePublicKey, late)
	after, _ := store.Get(ticket.Request.ID)
	t.Logf("consume after expiry: err=%v ; stored status afterwards=%s", err, after.Status)
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
	if after.Status == StatusApproved {
		t.Errorf("expired request stays APPROVED forever; there is no EXPIRED state")
	}
}

func TestReview_WhoApprovedIsNotRecorded(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := time.Now()
	ticket, _ := s.Issue(testInput(), now)
	approved, _ := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, now)
	b, _ := json.Marshal(approved)
	t.Logf("approved request as stored/serialized: %s", b)
}

func TestReview_TimestampTextDoesNotSortChronologically(t *testing.T) {
	const layout = "2006-01-02T15:04:05.999999999Z07:00" // the layout used by SQLiteStore
	earlier := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	later := earlier.Add(500 * time.Millisecond)
	a, b := earlier.Format(layout), later.Format(layout)
	t.Logf("earlier=%q later=%q ; string compare says earlier<later: %v", a, b, a < b)
	if !(a < b) {
		t.Errorf("TEXT timestamps written by SQLiteStore do not sort in time order")
	}
}
