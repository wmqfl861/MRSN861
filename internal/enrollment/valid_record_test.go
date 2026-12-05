package enrollment

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// ValidRecord is the check a reader makes before it uses a stored request as evidence: the
// record has to be one the lifecycle could have written. Every valid record in these tests
// comes from the real transitions, so that the check cannot drift from what the service writes.

// issued issues a request for the device with the roles given and gives the store it was
// written to and the ticket.
func issued(t *testing.T, roles ...string) (*MemoryStore, *Service, Ticket, time.Time) {
	t.Helper()
	store := NewMemoryStore()
	s, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := testKey()
	now := testNow()
	if roles == nil {
		roles = []string{"peer", "relay", "egress"}
	}
	ticket, err := s.Issue(Input{DeviceID: device, Label: "cn-dynamic-01", Region: "MAINLAND_CHINA", OS: "Ubuntu 24 LTS", DevicePublicKey: []byte(pub), RequestedRoles: roles, TTL: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	return store, s, ticket, now
}

func stored(t *testing.T, store *MemoryStore, id string) Request {
	t.Helper()
	r, err := store.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// approved, redeemed, activated: the lifecycle up to that point.
func approved(t *testing.T, s *Service, ticket Ticket, now time.Time, roles ...string) {
	t.Helper()
	if roles == nil {
		roles = []string{"PEER", "EGRESS"}
	}
	if _, err := s.ApproveWithRoles(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, roles, now); err != nil {
		t.Fatal(err)
	}
}

func redeemed(t *testing.T, s *Service, ticket Ticket, now time.Time) {
	t.Helper()
	if _, err := s.Consume(ticket.Request.ID, ticket.Token, consumeSignature(ticket.Request.ID, ticket.Token), now); err != nil {
		t.Fatal(err)
	}
}

func activated(t *testing.T, s *Service, ticket Ticket, now time.Time) {
	t.Helper()
	bindTestSetupKey(t, s, ticket.Request.ID)
	if _, err := s.MarkActive(ticket.Request.ID, "test-peer-1", now); err != nil {
		t.Fatal(err)
	}
}

// everyRecordTheLifecycleWrites is one stored request per status, each reached through the
// transitions that reach it.
func everyRecordTheLifecycleWrites(t *testing.T) map[string]Request {
	t.Helper()
	out := map[string]Request{}
	{
		store, _, ticket, _ := issued(t)
		out["PENDING"] = stored(t, store, ticket.Request.ID)
	}
	{
		store, s, ticket, now := issued(t)
		approved(t, s, ticket, now)
		out["APPROVED"] = stored(t, store, ticket.Request.ID)
	}
	{
		store, s, ticket, now := issued(t)
		approved(t, s, ticket, now)
		redeemed(t, s, ticket, now)
		out["PROVISIONING"] = stored(t, store, ticket.Request.ID)
	}
	{
		store, s, ticket, now := issued(t)
		approved(t, s, ticket, now)
		redeemed(t, s, ticket, now)
		bindTestSetupKey(t, s, ticket.Request.ID) // a key bound before the first read after redemption
		out["PROVISIONING with a key"] = stored(t, store, ticket.Request.ID)
	}
	{
		store, s, ticket, now := issued(t)
		approved(t, s, ticket, now)
		redeemed(t, s, ticket, now)
		activated(t, s, ticket, now)
		out["ACTIVE"] = stored(t, store, ticket.Request.ID)
	}
	{
		store, s, ticket, now := issued(t)
		if _, err := s.Reject(ticket.Request.ID, owner, now); err != nil {
			t.Fatal(err)
		}
		out["REJECTED"] = stored(t, store, ticket.Request.ID)
	}
	{
		store, s, ticket, now := issued(t)
		if _, err := s.Expire(ticket.Request.ID, now.Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		out["EXPIRED"] = stored(t, store, ticket.Request.ID)
	}
	{
		store, s, ticket, now := issued(t)
		approved(t, s, ticket, now)
		if _, err := s.Revoke(ticket.Request.ID, owner, now); err != nil {
			t.Fatal(err)
		}
		out["REVOKED before redemption"] = stored(t, store, ticket.Request.ID)
	}
	{
		// Revoked after activation: the status is committed even where cleanup cannot run.
		store, s, ticket, now := issued(t)
		approved(t, s, ticket, now)
		redeemed(t, s, ticket, now)
		activated(t, s, ticket, now)
		if _, err := s.Revoke(ticket.Request.ID, owner, now); err != nil && !errors.Is(err, ErrCleanupFailed) {
			t.Fatal(err)
		}
		out["REVOKED after activation"] = stored(t, store, ticket.Request.ID)
	}
	{
		// The migration's quarantine keeps a record that reached it with references.
		store, s, ticket, now := issued(t)
		approved(t, s, ticket, now)
		redeemed(t, s, ticket, now)
		activated(t, s, ticket, now)
		r := stored(t, store, ticket.Request.ID)
		r.Status = StatusLegacyReconciliation
		out["LEGACY_RECONCILIATION"] = r
	}
	return out
}

func TestEveryRecordTheLifecycleWritesIsValid(t *testing.T) {
	records := everyRecordTheLifecycleWrites(t)
	want := []string{
		"PENDING", "APPROVED", "PROVISIONING", "PROVISIONING with a key", "ACTIVE",
		"REJECTED", "EXPIRED", "REVOKED before redemption", "REVOKED after activation", "LEGACY_RECONCILIATION",
	}
	if len(records) != len(want) {
		t.Fatalf("the lifecycle writes %d kinds of record, the test lists %d", len(records), len(want))
	}
	for name, r := range records {
		if err := ValidRecord(r); err != nil {
			t.Errorf("%s: a record the lifecycle writes must be valid, got %v", name, err)
		}
	}
}

// The service takes the time of every transition from its caller, and holds it to one thing
// only: it is before the deadline. It never compares it with the time of an earlier transition.
// A service on two hosts, or one whose clock stepped back, can therefore leave an approval
// stored as earlier than the issue, or a redemption earlier than the approval. That is a record
// the lifecycle wrote, and a reader that refused it would refuse a real store for a clock.
func TestTimesTheServiceDoesNotOrderAreNotOrderedByTheReader(t *testing.T) {
	store, s, ticket, issuedAt := issued(t)
	back := issuedAt.Add(-time.Minute)
	approved(t, s, ticket, back)                      // a minute before the issue, by the clock
	redeemed(t, s, ticket, back.Add(-time.Minute))    // two minutes before it
	activated(t, s, ticket, back.Add(-2*time.Minute)) // three
	if err := ValidRecord(stored(t, store, ticket.Request.ID)); err != nil {
		t.Fatalf("the service wrote this record, and the reader has to take it: %v", err)
	}

	// The deadline is the one time the service holds a transition to. A request whose deadline
	// has passed is expired before it is approved, so no approval is ever stored at it.
	pendingStore, pendingService, pending, _ := issued(t)
	if _, err := pendingService.Approve(pending.Request.ID, pending.Request.DeviceKeyFingerprint, owner, pending.Request.ExpiresAt); !errors.Is(err, ErrExpired) {
		t.Fatalf("an approval at the deadline: want ErrExpired, got %v", err)
	}
	if got := stored(t, pendingStore, pending.Request.ID); got.Status != StatusExpired || got.ApprovedAt != nil {
		t.Errorf("the request expired instead: %+v", got)
	}
}

// An ACTIVE record is the evidence that the device is enrolled. It has to carry the whole
// chain: who approved which roles, when the device redeemed the token with its key, and which
// key and peer the activation committed.
func TestAnActiveRecordNeedsItsWholeChainOfEvidence(t *testing.T) {
	active := everyRecordTheLifecycleWrites(t)["ACTIVE"]
	cases := map[string]struct {
		breakIt func(*Request)
		wantErr string
	}{
		"no approver":                   {func(r *Request) { r.ApprovedBy = "" }, "approval"},
		"no approval time":              {func(r *Request) { r.ApprovedAt = nil }, "approval"},
		"no approved roles":             {func(r *Request) { r.ApprovedRoles = nil }, "approval"},
		"a role that was not requested": {func(r *Request) { r.ApprovedRoles = []string{"PEER", "ROUTING_PEER"} }, "approval"},
		"PEER not approved":             {func(r *Request) { r.ApprovedRoles = []string{"EGRESS"} }, "approval"},
		"an approval at the deadline":   {func(r *Request) { at := active.ExpiresAt; r.ApprovedAt = &at }, "approval"},
		"an approval after the deadline": {func(r *Request) {
			at := active.ExpiresAt.Add(time.Nanosecond)
			r.ApprovedAt = &at
		}, "approval"},
		"an approval without a time":   {func(r *Request) { at := time.Time{}; r.ApprovedAt = &at }, "approval"},
		"no redemption":                {func(r *Request) { r.ConsumedAt = nil }, "redemption"},
		"a redemption at the deadline": {func(r *Request) { at := active.ExpiresAt; r.ConsumedAt = &at }, "redemption"},
		"a redemption after the deadline": {func(r *Request) {
			at := active.ExpiresAt.Add(time.Nanosecond)
			r.ConsumedAt = &at
		}, "redemption"},
		"a redemption without a time":    {func(r *Request) { at := time.Time{}; r.ConsumedAt = &at }, "redemption"},
		"no activation":                  {func(r *Request) { r.ActivatedAt = nil }, "activation"},
		"no setup key":                   {func(r *Request) { r.SubstrateSetupKeyID = "" }, "activation"},
		"a setup key of another shape":   {func(r *Request) { r.SubstrateSetupKeyID = "not a key" }, "activation"},
		"no peer":                        {func(r *Request) { r.SubstratePeerID = "" }, "activation"},
		"revoked while active":           {func(r *Request) { r.RevokedAt = r.ActivatedAt }, "ACTIVE"},
		"rejected while active":          {func(r *Request) { r.RejectedAt = r.ActivatedAt }, "ACTIVE"},
		"a rejected-by while active":     {func(r *Request) { r.RejectedBy = owner }, "ACTIVE"},
		"a revoked-by while active":      {func(r *Request) { r.RevokedBy = owner }, "ACTIVE"},
		"cleaned up while active":        {func(r *Request) { r.SubstrateCleanedAt = r.ActivatedAt }, "ACTIVE"},
		"an activation without a time":   {func(r *Request) { at := time.Time{}; r.ActivatedAt = &at }, "activation"},
		"a blank request ID":             {func(r *Request) { r.ID = " \t" }, "request ID"},
		"an unknown status":              {func(r *Request) { r.Status = "CONSUMED" }, `unknown status "CONSUMED"`},
		"no status":                      {func(r *Request) { r.Status = "" }, `unknown status ""`},
		"a device ID of another shape":   {func(r *Request) { r.DeviceID = "not a device" }, "device ID"},
		"a fingerprint of another key":   {func(r *Request) { r.DeviceKeyFingerprint = strings.Repeat("0", 64) }, "device key"},
		"a key that is not a point":      {func(r *Request) { r.DevicePublicKey = [32]byte{} }, "device key"},
		"requested roles not normalized": {func(r *Request) { r.RequestedRoles = []string{"peer"} }, "requested roles"},
		"PEER not requested":             {func(r *Request) { r.RequestedRoles = []string{"RELAY"} }, "requested roles"},
		"a lifetime the issue refuses":   {func(r *Request) { r.ExpiresAt = r.CreatedAt.Add(30 * time.Second) }, "lifetime"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := active
			tc.breakIt(&r)
			if err := ValidRecord(r); !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("want ErrInvalidInput saying %q, got %v", tc.wantErr, err)
			}
		})
	}
	// The record itself is still valid: the copies were changed, not the evidence.
	if err := ValidRecord(active); err != nil {
		t.Errorf("the ACTIVE record as the lifecycle wrote it: %v", err)
	}
}

// The unfinished states have no later evidence: an approval that was not redeemed has no
// redemption, and a request nobody approved has no approval.
func TestUnfinishedRecordsCarryNoLaterEvidence(t *testing.T) {
	records := everyRecordTheLifecycleWrites(t)
	pending, approved := records["PENDING"], records["APPROVED"]
	at := pending.CreatedAt.Add(time.Minute)
	cases := map[string]struct {
		r       Request
		breakIt func(*Request)
		wantErr string
	}{
		"pending, with an approver":        {pending, func(r *Request) { r.ApprovedBy = owner }, "PENDING"},
		"pending, with a setup key":        {pending, func(r *Request) { r.SubstrateSetupKeyID = "test-setup-key" }, "PENDING"},
		"pending, with a peer":             {pending, func(r *Request) { r.SubstratePeerID = "test-peer-1" }, "PENDING"},
		"approved, redeemed":               {approved, func(r *Request) { r.ConsumedAt = &at }, "APPROVED"},
		"approved, activated":              {approved, func(r *Request) { r.ActivatedAt = &at }, "APPROVED"},
		"approved, with a peer":            {approved, func(r *Request) { r.SubstratePeerID = "test-peer-1" }, "APPROVED"},
		"provisioning, activated":          {records["PROVISIONING"], func(r *Request) { r.ActivatedAt = &at }, "PROVISIONING"},
		"provisioning, with a peer":        {records["PROVISIONING"], func(r *Request) { r.SubstratePeerID = "test-peer-1" }, "PROVISIONING"},
		"provisioning, without redemption": {records["PROVISIONING"], func(r *Request) { r.ConsumedAt = nil }, "redemption"},
		"provisioning, with a role approved that was not requested": {records["PROVISIONING"], func(r *Request) {
			r.RequestedRoles = []string{"PEER", "RELAY"}
			r.ApprovedRoles = []string{"PEER", "EGRESS"}
		}, "approval"},
		"pending, with a rejection":            {pending, func(r *Request) { r.RejectedAt, r.RejectedBy = &at, owner }, "PENDING"},
		"pending, with a revocation":           {pending, func(r *Request) { r.RevokedAt, r.RevokedBy = &at, owner }, "PENDING"},
		"pending, with a cleanup time":         {pending, func(r *Request) { r.SubstrateCleanedAt = &at }, "PENDING"},
		"approved, with a rejection":           {approved, func(r *Request) { r.RejectedAt, r.RejectedBy = &at, owner }, "APPROVED"},
		"approved, with a revocation":          {approved, func(r *Request) { r.RevokedAt, r.RevokedBy = &at, owner }, "APPROVED"},
		"approved, with a cleanup time":        {approved, func(r *Request) { r.SubstrateCleanedAt = &at }, "APPROVED"},
		"provisioning, with a rejection":       {records["PROVISIONING"], func(r *Request) { r.RejectedAt, r.RejectedBy = &at, owner }, "PROVISIONING"},
		"provisioning, with a revocation":      {records["PROVISIONING"], func(r *Request) { r.RevokedAt, r.RevokedBy = &at, owner }, "PROVISIONING"},
		"provisioning, with a cleanup time":    {records["PROVISIONING"], func(r *Request) { r.SubstrateCleanedAt = &at }, "PROVISIONING"},
		"provisioning, with a key never bound": {records["PROVISIONING with a key"], func(r *Request) { r.SubstrateSetupKeyID = "not a key" }, "PROVISIONING"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := tc.r
			tc.breakIt(&r)
			if err := ValidRecord(r); !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("want ErrInvalidInput saying %q, got %v", tc.wantErr, err)
			}
		})
	}
	// What is not held against an unfinished request: the actor of a transition it never
	// reached, when no time says the transition happened. The migration keeps such a row, and a
	// reader that refused it would refuse a store the service had just upgraded.
	for name, r := range map[string]Request{"PENDING": pending, "APPROVED": approved, "PROVISIONING": records["PROVISIONING"]} {
		r.RejectedBy, r.RevokedBy = "someone", "someone"
		if err := ValidRecord(r); err != nil {
			t.Errorf("%s: an actor without the time of its transition is not evidence of anything: %v", name, err)
		}
	}
}

// A request that has not ended has never been cleaned up. A row damaged to say so must not make
// the cleanup after its end believe that it already ran: the service drops a cleanup time when
// it ends a request, so the cleaner runs and the time on record is the time of that cleanup.
func TestACleanupTimeARequestShouldNotHaveDoesNotSurviveItsEnd(t *testing.T) {
	cases := map[string]struct {
		active bool // the request reached ACTIVE, so it references substrate resources
		end    func(s *Service, id string, now time.Time) error
	}{
		"rejected": {false, func(s *Service, id string, now time.Time) error { _, err := s.Reject(id, owner, now); return err }},
		"expired":  {false, func(s *Service, id string, now time.Time) error { _, err := s.Expire(id, now); return err }},
		"revoked":  {true, func(s *Service, id string, now time.Time) error { _, err := s.Revoke(id, owner, now); return err }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store, _, ticket, now := issued(t, "PEER")
			cleaner := &recordingCleaner{}
			service, err := NewService(store, WithCleaner(cleaner))
			if err != nil {
				t.Fatal(err)
			}
			if tc.active {
				approved(t, service, ticket, now, "PEER")
				redeemed(t, service, ticket, now)
				activated(t, service, ticket, now)
			}
			// The damage: a cleanup time on a request that is still live, from an hour before.
			damaged := stored(t, store, ticket.Request.ID)
			past := now.Add(-time.Hour)
			damaged.SubstrateCleanedAt = &past
			if err := store.CompareAndSwap(damaged.ID, damaged.Status, damaged); err != nil {
				t.Fatal(err)
			}
			if err := ValidRecord(stored(t, store, damaged.ID)); err == nil {
				t.Fatal("the reader must refuse a live request that says it was cleaned up")
			}

			at := now.Add(2 * time.Hour)
			if err := tc.end(service, ticket.Request.ID, at); err != nil {
				t.Fatal(err)
			}
			got := stored(t, store, ticket.Request.ID)
			if calls := cleaner.Calls(); len(calls) != 1 {
				t.Errorf("the end of the request must run the cleaner once, however the row was damaged: %d calls", len(calls))
			}
			if got.SubstrateCleanedAt == nil || !got.SubstrateCleanedAt.Equal(at) {
				t.Errorf("the time on record must be that of this cleanup, not the one of the damaged row: %v", got.SubstrateCleanedAt)
			}
		})
	}
}

// A record that ended authorizes nothing, so its evidence is not held against it. The
// migration keeps such records as it finds them, and a reader has no reason to refuse them:
// only their status is used. A status nothing knows is refused all the same.
func TestARecordThatEndedIsJudgedByItsStatusOnly(t *testing.T) {
	records := everyRecordTheLifecycleWrites(t)
	for _, name := range []string{"REJECTED", "EXPIRED", "REVOKED before redemption", "REVOKED after activation", "LEGACY_RECONCILIATION"} {
		r := records[name]
		// Whatever else it carries, a record that ended is what its own status says it is.
		r.ApprovedBy, r.ApprovedRoles = "", nil
		r.DeviceID = "a device ID of another shape"
		if err := ValidRecord(r); err != nil {
			t.Errorf("%s: a record that ended is judged by its status, got %v", name, err)
		}
		r.Status = "FINISHED"
		if err := ValidRecord(r); !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), `unknown status "FINISHED"`) {
			t.Errorf("%s: an unknown status must be refused, got %v", name, err)
		}
	}
}
