package enrollment

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordingCleaner struct {
	mu    sync.Mutex
	calls []Request
	err   error
}

func (c *recordingCleaner) Cleanup(r Request) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, r)
	return c.err
}

func (c *recordingCleaner) SetErr(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
}

func (c *recordingCleaner) Calls() []Request {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Request(nil), c.calls...)
}

// provisioning consumes an approved request, which is where the orchestrator starts.
func provisioning(t *testing.T, s *Service) (Ticket, time.Time) {
	t.Helper()
	ticket, now := issueAndApprove(t, s)
	if _, err := s.Consume(ticket.Request.ID, ticket.Token, consumeSignature(ticket.Request.ID, ticket.Token), now); err != nil {
		t.Fatal(err)
	}
	return ticket, now
}

// CR-10: an expired request used to stay APPROVED forever.
func TestExpiredRequestBecomesExpired(t *testing.T) {
	store := NewMemoryStore()
	s, _ := NewService(store)
	ticket, now := issueAndApprove(t, s)
	late := now.Add(11 * time.Minute)
	for i := 0; i < 2; i++ {
		if _, err := s.Consume(ticket.Request.ID, ticket.Token, consumeSignature(ticket.Request.ID, ticket.Token), late); !errors.Is(err, ErrExpired) {
			t.Fatalf("consume after expiry: got %v", err)
		}
		if stored, _ := store.Get(ticket.Request.ID); stored.Status != StatusExpired {
			t.Fatalf("stored status after expired consume = %s", stored.Status)
		}
	}
}

func TestExpiredPendingRequestBecomesExpired(t *testing.T) {
	store := NewMemoryStore()
	s, _ := NewService(store)
	now := testNow()
	ticket, _ := s.Issue(testInput(), now)
	late := now.Add(11 * time.Minute)
	if _, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, late); !errors.Is(err, ErrExpired) {
		t.Fatalf("approve after expiry: got %v", err)
	}
	if stored, _ := store.Get(ticket.Request.ID); stored.Status != StatusExpired || stored.ApprovedBy != "" {
		t.Fatalf("stored after expired approve: %+v", stored)
	}
	if _, err := s.ApproveWithRoles(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, []string{"PEER"}, late); !errors.Is(err, ErrExpired) {
		t.Fatalf("approve with roles after expiry: got %v", err)
	}
	// Once it is EXPIRED the request is terminal.
	if _, err := s.Reject(ticket.Request.ID, owner, late); !errors.Is(err, ErrConflict) {
		t.Fatalf("reject after expiry: got %v", err)
	}
	// An explicit rejection is the owner's decision and succeeds even after the deadline.
	second, _ := s.Issue(testInput(), now)
	if got, err := s.Reject(second.Request.ID, owner, late); err != nil || got.Status != StatusRejected {
		t.Fatalf("%+v %v", got, err)
	}
}

// An attempt that expires the request must say so even when the substrate is down;
// the pending cleanup is still reported alongside.
func TestExpiredRequestReportsExpiryEvenWhenCleanupFails(t *testing.T) {
	store := NewMemoryStore()
	cleaner := &recordingCleaner{err: errors.New("NetBird API returned HTTP 503")}
	s, _ := NewService(store, WithCleaner(cleaner))
	ticket, now := issueAndApprove(t, s)
	late := now.Add(11 * time.Minute)
	if _, err := s.Consume(ticket.Request.ID, ticket.Token, consumeSignature(ticket.Request.ID, ticket.Token), late); !errors.Is(err, ErrExpired) || !errors.Is(err, ErrCleanupFailed) {
		t.Errorf("consume after expiry: got %v", err)
	}
	if stored, _ := store.Get(ticket.Request.ID); stored.Status != StatusExpired || stored.SubstrateCleanedAt != nil {
		t.Fatalf("%+v", stored)
	}
	pending, _ := s.Issue(testInput(), now)
	if _, err := s.Approve(pending.Request.ID, pending.Request.DeviceKeyFingerprint, owner, late); !errors.Is(err, ErrExpired) || !errors.Is(err, ErrCleanupFailed) {
		t.Errorf("approve after expiry: got %v", err)
	}
	if stored, _ := store.Get(pending.Request.ID); stored.Status != StatusExpired {
		t.Fatalf("%+v", stored)
	}
}

func TestExpire(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := testNow()
	pending, _ := s.Issue(testInput(), now)
	approvedTicket, _ := issueAndApprove(t, s)
	activeTicket, _ := provisioning(t, s)
	if _, err := s.MarkActive(activeTicket.Request.ID, "c9f8v7q0", now); err != nil {
		t.Fatal(err)
	}
	rejected, _ := s.Issue(testInput(), now)
	if _, err := s.Reject(rejected.Request.ID, owner, now); err != nil {
		t.Fatal(err)
	}
	revoked, _ := issueAndApprove(t, s)
	if _, err := s.Revoke(revoked.Request.ID, owner, now); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{pending.Request.ID, approvedTicket.Request.ID} {
		if _, err := s.Expire(id, now.Add(10*time.Minute-time.Nanosecond)); !errors.Is(err, ErrConflict) {
			t.Errorf("expire before the deadline: got %v", err)
		}
		// The deadline itself counts as expired; repeating the transition must not error.
		for _, at := range []time.Time{now.Add(10 * time.Minute), now.Add(11 * time.Minute)} {
			got, err := s.Expire(id, at)
			if err != nil || got.Status != StatusExpired {
				t.Errorf("Expire(%s) at %s: %+v %v", id, at, got, err)
			}
		}
	}
	for _, id := range []string{activeTicket.Request.ID, rejected.Request.ID, revoked.Request.ID} {
		if _, err := s.Expire(id, now.Add(11*time.Minute)); !errors.Is(err, ErrConflict) {
			t.Errorf("expire finished request %s: got %v", id, err)
		}
	}
	if _, err := s.Expire("missing", now.Add(11*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestApproveIsIdempotent(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	ticket, now := issueAndApprove(t, s)
	id, fp := ticket.Request.ID, ticket.Request.DeviceKeyFingerprint
	later := now.Add(time.Minute)
	if _, err := s.Approve(id, "00", owner, later); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("repeat with another fingerprint: got %v", err)
	}
	again, err := s.Approve(id, fp, "owner-passkey-2", later)
	if err != nil {
		t.Fatal(err)
	}
	if again.ApprovedBy != owner || again.ApprovedAt == nil || !again.ApprovedAt.Equal(now) {
		t.Fatalf("repeat must keep the first approval on record: %+v", again)
	}
	// A different grant on an approved request conflicts instead of silently changing the roles.
	in := testInput()
	in.RequestedRoles = []string{"PEER", "EGRESS"}
	rich, _ := s.Issue(in, now)
	rid, rfp := rich.Request.ID, rich.Request.DeviceKeyFingerprint
	if _, err = s.ApproveWithRoles(rid, rfp, owner, []string{"PEER"}, now); err != nil {
		t.Fatal(err)
	}
	if again, err = s.ApproveWithRoles(rid, rfp, owner, []string{"peer"}, later); err != nil || len(again.ApprovedRoles) != 1 {
		t.Fatalf("%+v %v", again, err)
	}
	if _, err = s.ApproveWithRoles(rid, rfp, owner, []string{"PEER", "EGRESS"}, later); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
	// Approval cannot be repeated once the device has consumed the token.
	if _, err = s.Consume(id, ticket.Token, consumeSignature(id, ticket.Token), later); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Approve(id, fp, owner, later); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
}

func TestRejectRecordsActorAndIsIdempotent(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := testNow()
	ticket, _ := s.Issue(testInput(), now)
	id := ticket.Request.ID
	if _, err := s.Reject(id, "  ", now); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("got %v", err)
	}
	got, err := s.Reject(id, owner, now)
	if err != nil || got.Status != StatusRejected || got.RejectedBy != owner || got.RejectedAt == nil || !got.RejectedAt.Equal(now) {
		t.Fatalf("%+v %v", got, err)
	}
	again, err := s.Reject(id, "owner-passkey-2", now.Add(time.Minute))
	if err != nil || again.RejectedBy != owner || again.RejectedAt == nil || !again.RejectedAt.Equal(now) {
		t.Fatalf("repeat must keep the first rejection on record: %+v %v", again, err)
	}
	// A rejected request is terminal: it cannot be approved, consumed or revoked.
	if _, err := s.Approve(id, ticket.Request.DeviceKeyFingerprint, owner, now); !errors.Is(err, ErrConflict) {
		t.Errorf("approve after reject: got %v", err)
	}
	if _, err := s.Consume(id, ticket.Token, consumeSignature(id, ticket.Token), now); !errors.Is(err, ErrConflict) {
		t.Errorf("consume after reject: got %v", err)
	}
	if _, err := s.Revoke(id, owner, now); !errors.Is(err, ErrConflict) {
		t.Errorf("revoke after reject: got %v", err)
	}
	// Once approved the request must be revoked, not rejected.
	approvedTicket, _ := issueAndApprove(t, s)
	if _, err := s.Reject(approvedTicket.Request.ID, owner, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
}

func TestMarkActiveBindsObservedPeer(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	ticket, now := provisioning(t, s)
	id := ticket.Request.ID
	at := now.Add(time.Minute)
	for _, peer := range []string{"", " ", "peer id", "peer/id", "../peer", "p?x", strings.Repeat("a", 129)} {
		if _, err := s.MarkActive(id, peer, at); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("peer ID %q: got %v", peer, err)
		}
	}
	got, err := s.MarkActive(id, "c9f8v7q0", at)
	if err != nil || got.Status != StatusActive || got.SubstratePeerID != "c9f8v7q0" || got.ActivatedAt == nil || !got.ActivatedAt.Equal(at) {
		t.Fatalf("%+v %v", got, err)
	}
	again, err := s.MarkActive(id, "c9f8v7q0", at.Add(time.Minute))
	if err != nil || again.ActivatedAt == nil || !again.ActivatedAt.Equal(at) {
		t.Fatalf("repeat must keep the first activation on record: %+v %v", again, err)
	}
	if _, err = s.MarkActive(id, "c9f8v7q1", at); !errors.Is(err, ErrConflict) {
		t.Fatalf("another peer for the same request: got %v", err)
	}
	// No peer can be bound before the device proved possession of its key.
	approvedOnly, _ := issueAndApprove(t, s)
	if _, err = s.MarkActive(approvedOnly.Request.ID, "c9f8v7q2", at); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
}

func TestSetSetupKey(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	ticket, _ := provisioning(t, s)
	id := ticket.Request.ID
	if _, err := s.SetSetupKey(id, "key 1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("got %v", err)
	}
	got, err := s.SetSetupKey(id, "2531583362")
	if err != nil || got.SubstrateSetupKeyID != "2531583362" || got.Status != StatusProvisioning {
		t.Fatalf("%+v %v", got, err)
	}
	if again, err := s.SetSetupKey(id, "2531583362"); err != nil || again.SubstrateSetupKeyID != "2531583362" {
		t.Fatalf("%+v %v", again, err)
	}
	// One request owns at most one live setup key.
	if _, err = s.SetSetupKey(id, "2531583363"); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
	// Nothing may be created on the substrate before proof of possession.
	approvedOnly, _ := issueAndApprove(t, s)
	if _, err := s.SetSetupKey(approvedOnly.Request.ID, "2531583364"); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
}

// raceSetupKeys binds a different key from each of 20 callers that start together and
// reports how many succeeded, how many got ErrConflict, which key is stored and any
// other error.
func raceSetupKeys(bind func(keyID string) error, stored func() string) (wins, conflicts int, key string, other []error) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := bind(fmt.Sprintf("key-%d", i))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, ErrConflict):
				conflicts++
			default:
				other = append(other, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	return wins, conflicts, stored(), other
}

func assertOneKeyWins(t *testing.T, wins, conflicts int, key string, other []error) {
	t.Helper()
	if wins != 1 || conflicts != 19 || len(other) > 0 || key == "" {
		t.Fatalf("wins = %d, conflicts = %d, stored key = %q, other errors = %v", wins, conflicts, key, other)
	}
}

// The first key recorded for a request must win. Two drivers that both believe their key
// is the bound one would leave a live one-off setup key that MRSN cannot find any more.
func TestSetSetupKeyFirstKeyWins(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	ticket, _ := provisioning(t, s)
	stored := func() string {
		r, err := s.store.Get(ticket.Request.ID)
		if err != nil || r.Status != StatusProvisioning {
			t.Fatalf("%+v %v", r, err)
		}
		return r.SubstrateSetupKeyID
	}
	bind := func(keyID string) error {
		_, err := s.SetSetupKey(ticket.Request.ID, keyID)
		return err
	}
	wins, conflicts, key, other := raceSetupKeys(bind, stored)
	assertOneKeyWins(t, wins, conflicts, key, other)
}

// A key bound between the service's decision and the store write makes the later bind
// fail, so that its caller knows it must delete the key it created.
func TestSetSetupKeyLostRaceToAnotherKey(t *testing.T) {
	store := &brokenStore{MemoryStore: NewMemoryStore()}
	s, _ := NewService(store)
	ticket, _ := provisioning(t, s)
	id := ticket.Request.ID
	store.beforeBind = func(m *MemoryStore) {
		store.beforeBind = nil
		if err := m.BindSetupKey(id, StatusProvisioning, "other-key"); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.SetSetupKey(id, "our-key"); !errors.Is(err, ErrConflict) || got.Status != "" {
		t.Fatalf("%+v %v", got, err)
	}
	if got, _ := store.Get(id); got.SubstrateSetupKeyID != "other-key" || got.Status != StatusProvisioning {
		t.Fatalf("%+v", got)
	}
}

func TestMemoryStoreBindSetupKey(t *testing.T) {
	store := NewMemoryStore()
	if err := store.Create(testRequest("r1", StatusProvisioning)); err != nil {
		t.Fatal(err)
	}
	stored := func() string {
		r, _ := store.Get("r1")
		return r.SubstrateSetupKeyID
	}
	bind := func(keyID string) error { return store.BindSetupKey("r1", StatusProvisioning, keyID) }
	wins, conflicts, key, other := raceSetupKeys(bind, stored)
	assertOneKeyWins(t, wins, conflicts, key, other)

	for _, tc := range []struct {
		name      string
		got, want error
	}{
		{"unknown request", store.BindSetupKey("missing", StatusProvisioning, "k1"), ErrNotFound},
		{"empty key", store.BindSetupKey("r1", StatusProvisioning, ""), ErrInvalidInput},
		{"another key", store.BindSetupKey("r1", StatusProvisioning, "another-key"), ErrConflict},
		{"another status", store.BindSetupKey("r1", StatusActive, "another-key"), ErrConflict},
	} {
		if !errors.Is(tc.got, tc.want) {
			t.Errorf("%s: got %v", tc.name, tc.got)
		}
	}
	// The same key again is a no-op, whatever the status is now.
	if err := store.BindSetupKey("r1", StatusActive, key); err != nil {
		t.Fatalf("got %v", err)
	}
	// The swap cannot move the binding either.
	r, _ := store.Get("r1")
	r.Status, r.SubstrateSetupKeyID = StatusActive, "moved"
	if err := store.CompareAndSwap("r1", StatusProvisioning, r); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.Get("r1"); got.Status != StatusActive || got.SubstrateSetupKeyID != key {
		t.Fatalf("%+v", got)
	}
}

func TestRevokeRecordsActor(t *testing.T) {
	s, _ := NewService(NewMemoryStore(), WithCleaner(&recordingCleaner{}))
	now := testNow()
	approvedTicket, _ := issueAndApprove(t, s)
	provisioningTicket, _ := provisioning(t, s)
	activeTicket, _ := provisioning(t, s)
	if _, err := s.MarkActive(activeTicket.Request.ID, "c9f8v7q0", now); err != nil {
		t.Fatal(err)
	}
	pending, _ := s.Issue(testInput(), now)
	rejected, _ := s.Issue(testInput(), now)
	if _, err := s.Reject(rejected.Request.ID, owner, now); err != nil {
		t.Fatal(err)
	}
	expired, _ := issueAndApprove(t, s)
	if _, err := s.Expire(expired.Request.ID, now.Add(11*time.Minute)); err != nil {
		t.Fatal(err)
	}

	at := now.Add(time.Minute)
	for _, id := range []string{approvedTicket.Request.ID, provisioningTicket.Request.ID, activeTicket.Request.ID} {
		if _, err := s.Revoke(id, " ", at); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("got %v", err)
		}
		got, err := s.Revoke(id, owner, at)
		if err != nil || got.Status != StatusRevoked || got.RevokedBy != owner || got.RevokedAt == nil || !got.RevokedAt.Equal(at) {
			t.Fatalf("%+v %v", got, err)
		}
		again, err := s.Revoke(id, "owner-passkey-2", at.Add(time.Hour))
		if err != nil || again.RevokedBy != owner || again.RevokedAt == nil || !again.RevokedAt.Equal(at) {
			t.Fatalf("repeat must keep the first revocation on record: %+v %v", again, err)
		}
	}
	for _, id := range []string{pending.Request.ID, rejected.Request.ID, expired.Request.ID} {
		if _, err := s.Revoke(id, owner, at); !errors.Is(err, ErrConflict) {
			t.Errorf("revoke request %s in state %s: got %v", id, mustStatus(t, s, id), err)
		}
	}
	// A revoked request is terminal, whatever credentials are presented.
	id, token := approvedTicket.Request.ID, approvedTicket.Token
	if _, err := s.Consume(id, token, consumeSignature(id, token), at); !errors.Is(err, ErrConflict) {
		t.Errorf("got %v", err)
	}
	if _, err := s.MarkActive(provisioningTicket.Request.ID, "c9f8v7q1", at); !errors.Is(err, ErrConflict) {
		t.Errorf("got %v", err)
	}
	if _, err := s.SetSetupKey(provisioningTicket.Request.ID, "2531583365"); !errors.Is(err, ErrConflict) {
		t.Errorf("got %v", err)
	}
}

func mustStatus(t *testing.T, s *Service, id string) Status {
	t.Helper()
	r, err := s.store.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return r.Status
}

func TestLifecycleKeepsAuditTrail(t *testing.T) {
	cleaner := &recordingCleaner{}
	s, _ := NewService(NewMemoryStore(), WithCleaner(cleaner))
	now := testNow()
	ticket, _ := s.Issue(testInput(), now)
	id, fp := ticket.Request.ID, ticket.Request.DeviceKeyFingerprint
	var statuses []Status
	step := func(r Request, err error) Request {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		statuses = append(statuses, r.Status)
		return r
	}
	step(s.Approve(id, fp, owner, now))
	step(s.Consume(id, ticket.Token, consumeSignature(id, ticket.Token), now.Add(time.Second)))
	step(s.SetSetupKey(id, "2531583362"))
	step(s.MarkActive(id, "c9f8v7q0", now.Add(2*time.Second)))
	final := step(s.Revoke(id, owner, now.Add(3*time.Second)))
	if want := []Status{StatusApproved, StatusProvisioning, StatusProvisioning, StatusActive, StatusRevoked}; !slices.Equal(statuses, want) {
		t.Fatalf("statuses = %v", statuses)
	}
	if final.DeviceID != device || final.ApprovedBy != owner || final.RevokedBy != owner || final.ApprovedRoles == nil || len(final.ApprovedRoles) != 1 {
		t.Fatalf("%+v", final)
	}
	for _, at := range []*time.Time{final.ApprovedAt, final.ConsumedAt, final.ActivatedAt, final.RevokedAt, final.SubstrateCleanedAt} {
		if at == nil {
			t.Fatalf("missing timestamp: %+v", final)
		}
	}
	if final.SubstrateSetupKeyID != "2531583362" || final.SubstratePeerID != "c9f8v7q0" {
		t.Fatalf("substrate references lost: %+v", final)
	}
}

func TestTerminalTransitionsRunSubstrateCleanup(t *testing.T) {
	cleaner := &recordingCleaner{}
	s, _ := NewService(NewMemoryStore(), WithCleaner(cleaner))
	now := testNow()
	rejected, _ := s.Issue(testInput(), now)
	if _, err := s.Reject(rejected.Request.ID, owner, now); err != nil {
		t.Fatal(err)
	}
	expired, _ := issueAndApprove(t, s)
	if _, err := s.Expire(expired.Request.ID, now.Add(11*time.Minute)); err != nil {
		t.Fatal(err)
	}
	ticket, _ := provisioning(t, s)
	if _, err := s.SetSetupKey(ticket.Request.ID, "2531583362"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkActive(ticket.Request.ID, "c9f8v7q0", now); err != nil {
		t.Fatal(err)
	}
	got, err := s.Revoke(ticket.Request.ID, owner, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.SubstrateCleanedAt == nil || !got.SubstrateCleanedAt.Equal(now) {
		t.Fatalf("cleanup time not recorded: %+v", got)
	}
	calls := cleaner.Calls()
	if len(calls) != 3 {
		t.Fatalf("cleanup calls = %d", len(calls))
	}
	if calls[0].Status != StatusRejected || calls[1].Status != StatusExpired {
		t.Fatalf("cleanup calls = %+v %+v", calls[0], calls[1])
	}
	if last := calls[2]; last.ID != ticket.Request.ID || last.Status != StatusRevoked || last.SubstrateSetupKeyID != "2531583362" || last.SubstratePeerID != "c9f8v7q0" {
		t.Fatalf("cleanup must get the substrate references: %+v", last)
	}
	// Repeating a finished transition does not call the substrate again.
	if _, err := s.Reject(rejected.Request.ID, owner, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Expire(expired.Request.ID, now.Add(12*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Revoke(ticket.Request.ID, owner, now); err != nil {
		t.Fatal(err)
	}
	if len(cleaner.Calls()) != 3 {
		t.Fatalf("cleanup calls = %d", len(cleaner.Calls()))
	}
}

func TestCleanupFailureIsReportedAndRetried(t *testing.T) {
	store := NewMemoryStore()
	cleaner := &recordingCleaner{err: errors.New("NetBird API returned HTTP 503")}
	s, _ := NewService(store, WithCleaner(cleaner))
	now := testNow()
	ticket, _ := provisioning(t, s)
	id := ticket.Request.ID
	if _, err := s.SetSetupKey(id, "2531583362"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Revoke(id, owner, now); !errors.Is(err, ErrCleanupFailed) {
		t.Fatalf("got %v", err)
	}
	// MRSN revokes first, so the device loses access even when the substrate is unreachable;
	// the pending cleanup stays visible.
	stored, _ := store.Get(id)
	if stored.Status != StatusRevoked || stored.RevokedBy != owner || stored.SubstrateCleanedAt != nil {
		t.Fatalf("%+v", stored)
	}
	later := now.Add(time.Minute)
	if _, err := s.Revoke(id, owner, later); !errors.Is(err, ErrCleanupFailed) {
		t.Fatalf("substrate still down: got %v", err)
	}
	cleaner.SetErr(nil)
	got, err := s.Revoke(id, owner, later)
	if err != nil || got.SubstrateCleanedAt == nil || !got.SubstrateCleanedAt.Equal(later) {
		t.Fatalf("repeat must retry the cleanup: %+v %v", got, err)
	}
	if got.RevokedAt == nil || !got.RevokedAt.Equal(now) || got.RevokedBy != owner {
		t.Fatalf("retry must keep the first revocation on record: %+v", got)
	}
	// Cleanup is the explicit retry for a request whose transition is long finished.
	second, _ := issueAndApprove(t, s)
	cleaner.SetErr(errors.New("NetBird API returned HTTP 503"))
	if _, err := s.Revoke(second.Request.ID, owner, now); !errors.Is(err, ErrCleanupFailed) {
		t.Fatalf("got %v", err)
	}
	cleaner.SetErr(nil)
	got, err = s.Cleanup(second.Request.ID, later)
	if err != nil || got.Status != StatusRevoked || got.SubstrateCleanedAt == nil || !got.SubstrateCleanedAt.Equal(later) {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestCleanupWithoutCleanerFailsWhenSubstrateReferencesExist(t *testing.T) {
	store := NewMemoryStore()
	s, _ := NewService(store) // no cleaner configured
	now := testNow()
	ticket, _ := provisioning(t, s)
	id := ticket.Request.ID
	if _, err := s.SetSetupKey(id, "2531583362"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Revoke(id, owner, now); !errors.Is(err, ErrCleanupFailed) {
		t.Fatalf("got %v", err)
	}
	if stored, _ := store.Get(id); stored.Status != StatusRevoked || stored.RevokedBy != owner || stored.SubstrateCleanedAt != nil {
		t.Fatalf("%+v", stored)
	}
	if _, err := s.Cleanup(id, now); !errors.Is(err, ErrCleanupFailed) {
		t.Fatalf("got %v", err)
	}
	// A request that never reached the substrate ends cleanly.
	pending, _ := s.Issue(testInput(), now)
	if got, err := s.Reject(pending.Request.ID, owner, now); err != nil || got.Status != StatusRejected {
		t.Fatalf("%+v %v", got, err)
	}
	// An explicit cleanup still needs a cleaner: without one nothing can be confirmed.
	if got, err := s.Cleanup(pending.Request.ID, now); !errors.Is(err, ErrCleanupFailed) || got.Status != "" {
		t.Fatalf("%+v %v", got, err)
	}
	// A registered peer counts as a substrate reference even without a setup key.
	active, _ := provisioning(t, s)
	if _, err := s.MarkActive(active.Request.ID, "c9f8v7q0", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Revoke(active.Request.ID, owner, now); !errors.Is(err, ErrCleanupFailed) {
		t.Fatalf("got %v", err)
	}
}

func TestCleanupOnlyAppliesToTerminalRequests(t *testing.T) {
	cleaner := &recordingCleaner{}
	s, _ := NewService(NewMemoryStore(), WithCleaner(cleaner))
	now := testNow()
	ticket, _ := issueAndApprove(t, s)
	id := ticket.Request.ID
	if _, err := s.Cleanup(id, now); !errors.Is(err, ErrConflict) {
		t.Errorf("got %v", err)
	}
	if _, err := s.Cleanup("missing", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("got %v", err)
	}
	if len(cleaner.Calls()) != 0 {
		t.Fatalf("cleanup calls = %d", len(cleaner.Calls()))
	}
	if _, err := s.Revoke(id, owner, now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Minute)
	cleaner.SetErr(errors.New("NetBird API returned HTTP 503"))
	if _, err := s.Cleanup(id, later); !errors.Is(err, ErrCleanupFailed) {
		t.Fatalf("got %v", err)
	}
	cleaner.SetErr(nil)
	got, err := s.Cleanup(id, later)
	if err != nil || got.SubstrateCleanedAt == nil || !got.SubstrateCleanedAt.Equal(later) {
		t.Fatalf("%+v %v", got, err)
	}
}

type mutatingCleaner struct{ err error }

func (c mutatingCleaner) Cleanup(r Request) error {
	r.RequestedRoles[0] = "EGRESS"
	r.Status = StatusActive
	return c.err
}

func TestCleanerCannotAlterStoredRequest(t *testing.T) {
	store := NewMemoryStore()
	s, _ := NewService(store, WithCleaner(mutatingCleaner{}))
	now := testNow()
	ticket, _ := issueAndApprove(t, s)
	if _, err := s.Revoke(ticket.Request.ID, owner, now); err != nil {
		t.Fatal(err)
	}
	stored, _ := store.Get(ticket.Request.ID)
	if stored.Status != StatusRevoked || stored.RequestedRoles[0] != "PEER" {
		t.Fatalf("cleaner changed the stored request: %+v", stored)
	}
}

// brokenStore fails store calls on demand and can act between a read and the swap that
// follows it, which is where a concurrent writer lands.
type brokenStore struct {
	*MemoryStore
	createErr, getErr, bindErr error
	swapErrFor                 func(Request) error
	beforeSwap, beforeBind     func(*MemoryStore)
}

func (b *brokenStore) Create(r Request) error {
	if b.createErr != nil {
		return b.createErr
	}
	return b.MemoryStore.Create(r)
}

func (b *brokenStore) Get(id string) (Request, error) {
	if b.getErr != nil {
		return Request{}, b.getErr
	}
	return b.MemoryStore.Get(id)
}

func (b *brokenStore) BindSetupKey(id string, expected Status, keyID string) error {
	if b.beforeBind != nil {
		b.beforeBind(b.MemoryStore)
	}
	if b.bindErr != nil {
		return b.bindErr
	}
	return b.MemoryStore.BindSetupKey(id, expected, keyID)
}

func (b *brokenStore) CompareAndSwap(id string, expected Status, next Request) error {
	if b.beforeSwap != nil {
		b.beforeSwap(b.MemoryStore)
	}
	if b.swapErrFor != nil {
		if err := b.swapErrFor(next); err != nil {
			return err
		}
	}
	return b.MemoryStore.CompareAndSwap(id, expected, next)
}

// A failing store must never look like a successful transition.
func TestStorageFailuresAreSurfaced(t *testing.T) {
	boom := errors.New("disk I/O error")
	s, _ := NewService(&brokenStore{MemoryStore: NewMemoryStore(), createErr: boom})
	if _, err := s.Issue(testInput(), testNow()); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}

	store := &brokenStore{MemoryStore: NewMemoryStore()}
	s, _ = NewService(store, WithCleaner(&recordingCleaner{}))
	now := testNow()
	pending, _ := s.Issue(testInput(), now)
	ticket, _ := issueAndApprove(t, s)
	provisioning, _ := provisioning(t, s)
	store.swapErrFor = func(Request) error { return boom }
	store.bindErr = boom
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"approve", func() error {
			_, err := s.Approve(pending.Request.ID, pending.Request.DeviceKeyFingerprint, owner, now)
			return err
		}},
		{"reject", func() error { _, err := s.Reject(pending.Request.ID, owner, now); return err }},
		{"consume", func() error {
			_, err := s.Consume(ticket.Request.ID, ticket.Token, consumeSignature(ticket.Request.ID, ticket.Token), now)
			return err
		}},
		{"expire", func() error { _, err := s.Expire(ticket.Request.ID, now.Add(11*time.Minute)); return err }},
		{"revoke", func() error { _, err := s.Revoke(ticket.Request.ID, owner, now); return err }},
		{"set setup key", func() error { _, err := s.SetSetupKey(provisioning.Request.ID, "2531583362"); return err }},
		{"mark active", func() error { _, err := s.MarkActive(provisioning.Request.ID, "c9f8v7q0", now); return err }},
	} {
		if err := tc.call(); !errors.Is(err, boom) {
			t.Errorf("%s: got %v", tc.name, err)
		}
	}
	for id, want := range map[string]Status{
		pending.Request.ID:      StatusPending,
		ticket.Request.ID:       StatusApproved,
		provisioning.Request.ID: StatusProvisioning,
	} {
		if got := mustStatus(t, s, id); got != want {
			t.Errorf("request %s is %s after a failed %s", id, got, want)
		}
	}

	// A cleanup whose success cannot be recorded is reported as well, and stays retryable.
	store.swapErrFor = func(next Request) error {
		if next.SubstrateCleanedAt != nil {
			return boom
		}
		return nil
	}
	if _, err := s.Revoke(ticket.Request.ID, owner, now); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	if stored, _ := store.Get(ticket.Request.ID); stored.Status != StatusRevoked || stored.SubstrateCleanedAt != nil {
		t.Fatalf("%+v", stored)
	}
	store.swapErrFor = nil
	if got, err := s.Revoke(ticket.Request.ID, owner, now); err != nil || got.SubstrateCleanedAt == nil {
		t.Fatalf("%+v %v", got, err)
	}

	store.getErr = boom
	if _, err := s.Revoke(ticket.Request.ID, owner, now); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}

func TestLostRaceToAnotherTransitionReturnsConflict(t *testing.T) {
	store := &brokenStore{MemoryStore: NewMemoryStore()}
	s, _ := NewService(store)
	now := testNow()
	pending, _ := s.Issue(testInput(), now)
	ticket, _ := issueAndApprove(t, s)
	provisioning, _ := provisioning(t, s)
	lost := func(id string) {
		t.Helper()
		// Another process changes the request between the service's decision and the
		// store write that follows it.
		revoke := func(m *MemoryStore) {
			r, err := m.Get(id)
			if err != nil {
				t.Fatal(err)
			}
			from := r.Status
			r.Status = StatusRevoked
			if err = m.CompareAndSwap(id, from, r); err != nil {
				t.Fatal(err)
			}
		}
		store.beforeSwap = revoke
		store.beforeBind = revoke
	}
	for _, tc := range []struct {
		name string
		id   string
		call func() error
	}{
		{"approve", pending.Request.ID, func() error {
			_, err := s.Approve(pending.Request.ID, pending.Request.DeviceKeyFingerprint, owner, now)
			return err
		}},
		{"reject", pending.Request.ID, func() error { _, err := s.Reject(pending.Request.ID, owner, now); return err }},
		{"consume", ticket.Request.ID, func() error {
			_, err := s.Consume(ticket.Request.ID, ticket.Token, consumeSignature(ticket.Request.ID, ticket.Token), now)
			return err
		}},
		{"expire", ticket.Request.ID, func() error { _, err := s.Expire(ticket.Request.ID, now.Add(11*time.Minute)); return err }},
		{"set setup key", provisioning.Request.ID, func() error { _, err := s.SetSetupKey(provisioning.Request.ID, "2531583362"); return err }},
		{"mark active", provisioning.Request.ID, func() error { _, err := s.MarkActive(provisioning.Request.ID, "c9f8v7q0", now); return err }},
	} {
		lost(tc.id)
		if err := tc.call(); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: got %v", tc.name, err)
		}
		if stored, _ := store.Get(tc.id); stored.Status != StatusRevoked || stored.SubstratePeerID != "" || stored.SubstrateSetupKeyID != "" {
			t.Errorf("%s: losing transition left traces: %+v", tc.name, stored)
		}
	}
	if stored, _ := store.Get(pending.Request.ID); stored.ApprovedBy != "" || stored.RejectedBy != "" {
		t.Fatalf("a losing approval or rejection left an actor on record: %+v", stored)
	}
}

func TestConcurrentIdempotentTransitionsAllSucceed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, s *Service) string
		apply func(s *Service, id string, at time.Time) error
	}{
		{"reject", func(t *testing.T, s *Service) string {
			ticket, err := s.Issue(testInput(), testNow())
			if err != nil {
				t.Fatal(err)
			}
			return ticket.Request.ID
		}, func(s *Service, id string, at time.Time) error {
			_, err := s.Reject(id, owner, at)
			return err
		}},
		{"expire", func(t *testing.T, s *Service) string {
			ticket, _ := issueAndApprove(t, s)
			return ticket.Request.ID
		}, func(s *Service, id string, at time.Time) error {
			_, err := s.Expire(id, at)
			return err
		}},
		{"revoke", func(t *testing.T, s *Service) string {
			ticket, _ := provisioning(t, s)
			return ticket.Request.ID
		}, func(s *Service, id string, at time.Time) error {
			_, err := s.Revoke(id, owner, at)
			return err
		}},
		{"mark active", func(t *testing.T, s *Service) string {
			ticket, _ := provisioning(t, s)
			return ticket.Request.ID
		}, func(s *Service, id string, at time.Time) error {
			_, err := s.MarkActive(id, "c9f8v7q0", at)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := NewService(NewMemoryStore(), WithCleaner(&recordingCleaner{}))
			id := tc.setup(t, s)
			at := testNow().Add(11 * time.Minute)
			var wg sync.WaitGroup
			errs := make(chan error, 20)
			for i := 0; i < 20; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := tc.apply(s, id, at); err != nil {
						errs <- err
					}
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Errorf("repeat lost a race: %v", err)
			}
		})
	}
}
