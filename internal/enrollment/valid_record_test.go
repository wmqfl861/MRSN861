package enrollment

import (
	"database/sql"
	"errors"
	"reflect"
	"strconv"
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

// The service records the time its caller hands it, and a reader takes a stored time as
// evidence only when it is set. The two agree because the service refuses the one time that is
// no time. Handed the zero time, it made the transition and stored a time no reader takes:
// one such record was enough to make the reconciliation refuse the whole store. No call that
// takes a time makes a change with the zero time, and the request is as it was.
func TestTheServiceRefusesTheZeroTime(t *testing.T) {
	zero := time.Time{}
	approvedChain := func(t *testing.T, s *Service, ticket Ticket, now time.Time) { approved(t, s, ticket, now) }
	redeemedChain := func(t *testing.T, s *Service, ticket Ticket, now time.Time) {
		approved(t, s, ticket, now)
		redeemed(t, s, ticket, now)
	}
	cases := map[string]struct {
		prepare func(t *testing.T, s *Service, ticket Ticket, now time.Time) // the chain up to the state the call needs
		call    func(s *Service, ticket Ticket) error
	}{
		"Approve": {nil, func(s *Service, ticket Ticket) error {
			_, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, zero)
			return err
		}},
		"ApproveWithRoles": {nil, func(s *Service, ticket Ticket) error {
			_, err := s.ApproveWithRoles(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, []string{"PEER"}, zero)
			return err
		}},
		"Reject": {nil, func(s *Service, ticket Ticket) error {
			_, err := s.Reject(ticket.Request.ID, owner, zero)
			return err
		}},
		"Consume": {approvedChain, func(s *Service, ticket Ticket) error {
			_, err := s.Consume(ticket.Request.ID, ticket.Token, consumeSignature(ticket.Request.ID, ticket.Token), zero)
			return err
		}},
		"Expire": {approvedChain, func(s *Service, ticket Ticket) error {
			_, err := s.Expire(ticket.Request.ID, zero)
			return err
		}},
		"Revoke": {approvedChain, func(s *Service, ticket Ticket) error {
			_, err := s.Revoke(ticket.Request.ID, owner, zero)
			return err
		}},
		"MarkActive": {func(t *testing.T, s *Service, ticket Ticket, now time.Time) {
			redeemedChain(t, s, ticket, now)
			bindTestSetupKey(t, s, ticket.Request.ID)
		}, func(s *Service, ticket Ticket) error {
			_, err := s.MarkActive(ticket.Request.ID, "test-peer-1", zero)
			return err
		}},
		"Cleanup": {func(t *testing.T, s *Service, ticket Ticket, now time.Time) {
			redeemedChain(t, s, ticket, now)
			activated(t, s, ticket, now)
			if _, err := s.Revoke(ticket.Request.ID, owner, now); err != nil {
				t.Fatal(err)
			}
		}, func(s *Service, ticket Ticket) error {
			_, err := s.Cleanup(ticket.Request.ID, zero)
			return err
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store, _, ticket, now := issued(t)
			cleaner := &recordingCleaner{}
			s, err := NewService(store, WithCleaner(cleaner))
			if err != nil {
				t.Fatal(err)
			}
			if tc.prepare != nil {
				tc.prepare(t, s, ticket, now)
			}
			before, calls := stored(t, store, ticket.Request.ID), len(cleaner.Calls())
			if err := tc.call(s, ticket); !errors.Is(err, ErrInvalidInput) {
				t.Errorf("%s with the zero time: want ErrInvalidInput, got %v", name, err)
			}
			if got := stored(t, store, ticket.Request.ID); !reflect.DeepEqual(got, before) {
				t.Errorf("%s with the zero time changed the request:\n got  %+v\nwant %+v", name, got, before)
			}
			if len(cleaner.Calls()) != calls {
				t.Errorf("%s with the zero time ran the cleaner", name)
			}
		})
	}

	// Issue is the one call that has no request to leave as it was: it leaves none.
	pub, _ := testKey()
	fresh, err := NewService(NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	if ticket, err := fresh.Issue(Input{DeviceID: device, Label: "cn-dynamic-01", Region: "MAINLAND_CHINA", OS: "Ubuntu 24 LTS", DevicePublicKey: []byte(pub), RequestedRoles: []string{"PEER"}, TTL: time.Hour}, zero); !errors.Is(err, ErrInvalidInput) || ticket.Request.ID != "" {
		t.Errorf("Issue with the zero time: want ErrInvalidInput and no request, got %q, %v", ticket.Request.ID, err)
	}
	// A redemption refused for its time redeemed nothing: the token still works.
	_, s, ticket, now := issued(t)
	approved(t, s, ticket, now)
	redeemed(t, s, ticket, now)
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
		"pending, issued at no time": {pending, func(r *Request) {
			r.CreatedAt, r.ExpiresAt = time.Time{}, time.Time{}.Add(time.Hour)
		}, "issued at no time"},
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
}

// The actor of a transition a request never reached, when no time says the transition happened,
// is held against no live record. It is inert: nothing reads it, and what says whether a request
// was rejected or revoked is its status and the time of that. The migration keeps such a row,
// and the service then takes it on to ACTIVE with the actor still on it. A reader that refused
// it would refuse a store the service had just upgraded, and one it had then written.
func TestAnActorWithoutItsTransitionIsHeldAgainstNoLiveRecord(t *testing.T) {
	records := everyRecordTheLifecycleWrites(t)
	for _, name := range []string{"PENDING", "APPROVED", "PROVISIONING", "PROVISIONING with a key", "ACTIVE"} {
		r := records[name]
		r.RejectedBy, r.RevokedBy = "someone", "someone"
		if err := ValidRecord(r); err != nil {
			t.Errorf("%s: an actor without the time of its transition is not evidence of anything: %v", name, err)
		}
	}

	// A provisioning request that carries one, as a row the migration kept does, comes out of an
	// activation still carrying it, and the reader takes the record.
	store, s, ticket, now := issued(t)
	if _, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Consume(ticket.Request.ID, ticket.Token, consumeSignature(ticket.Request.ID, ticket.Token), now); err != nil {
		t.Fatal(err)
	}
	bindTestSetupKey(t, s, ticket.Request.ID)
	damaged := stored(t, store, ticket.Request.ID)
	damaged.RejectedBy, damaged.RevokedBy = "someone", "someone"
	if err := store.CompareAndSwap(damaged.ID, damaged.Status, damaged); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkActive(ticket.Request.ID, "test-peer-1", now); err != nil {
		t.Fatal(err)
	}
	got := stored(t, store, ticket.Request.ID)
	if got.Status != StatusActive || got.RejectedBy != "someone" || got.RevokedBy != "someone" {
		t.Errorf("the activation commits the request as it is: %+v", got)
	}
	if err := ValidRecord(got); err != nil {
		t.Errorf("the record the activation wrote: %v", err)
	}
}

// A live record that carries a time that is not set is named by the reconciliation, and that is
// not a dead end. The service can end the request, and a record that ended is taken whatever it
// carries; the device enrolls again. No step repairs such rows, and none is needed: the
// enrollment service has no program of its own, nothing but tests has ever written an
// enrollment database, and no test database outlives its test. This is the way out, should such
// a row turn up all the same. The store here is a file at the current schema, and the rows are
// damaged the way a caller that handed the service no time would have left them.
func TestALiveRecordTheReaderRefusesCanBeEndedThroughTheService(t *testing.T) {
	zero := time.Time{}
	revoke := func(s *Service, id string) error {
		_, err := s.Revoke(id, owner, testNow().Add(10*time.Minute))
		return err
	}
	expire := func(s *Service, id string) error {
		_, err := s.Expire(id, testNow().Add(10*time.Minute))
		return err
	}
	cases := map[string]struct {
		reach  Status // the state the request has reached when it is damaged
		damage func(t *testing.T, db *sql.DB, store *SQLiteStore, id string)
		end    func(s *Service, id string) error
	}{
		"issued at no time": {StatusPending, func(t *testing.T, db *sql.DB, _ *SQLiteStore, id string) {
			// The issue time is a column of its own; the zero time in the layout the store writes.
			execSQLiteFixture(t, db, `UPDATE mrsn_enrollment_requests SET created_at = ?, expires_at = ? WHERE id = ?`,
				formatStoredTime(zero), formatStoredTime(zero.Add(time.Hour)), id)
		}, expire},
		"approved at no time": {StatusApproved, func(t *testing.T, _ *sql.DB, store *SQLiteStore, id string) {
			damagePayload(t, store, id, func(r *Request) { r.ApprovedAt = &zero })
		}, revoke},
		"redeemed at no time": {StatusProvisioning, func(t *testing.T, _ *sql.DB, store *SQLiteStore, id string) {
			damagePayload(t, store, id, func(r *Request) { r.ConsumedAt = &zero })
		}, revoke},
		"activated at no time": {StatusActive, func(t *testing.T, _ *sql.DB, store *SQLiteStore, id string) {
			damagePayload(t, store, id, func(r *Request) { r.ActivatedAt = &zero })
		}, revoke},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store, db := newSQLiteStore(t)
			defer db.Close()
			cleaner := &recordingCleaner{}
			s, err := NewService(store, WithCleaner(cleaner))
			if err != nil {
				t.Fatal(err)
			}
			pub, _ := testKey()
			now := testNow()
			ticket, err := s.Issue(Input{DeviceID: device, Label: "cn-dynamic-01", Region: "MAINLAND_CHINA", OS: "Ubuntu 24 LTS", DevicePublicKey: []byte(pub), RequestedRoles: []string{"PEER"}, TTL: time.Hour}, now)
			if err != nil {
				t.Fatal(err)
			}
			switch tc.reach {
			case StatusActive:
				approved(t, s, ticket, now, "PEER")
				redeemed(t, s, ticket, now)
				activated(t, s, ticket, now)
			case StatusProvisioning:
				approved(t, s, ticket, now, "PEER")
				redeemed(t, s, ticket, now)
			case StatusApproved:
				approved(t, s, ticket, now, "PEER")
			}
			tc.damage(t, db, store, ticket.Request.ID)
			if requests, err := ReadCurrent(db); err != nil {
				t.Fatal(err)
			} else if err := ValidRecord(requests[0]); err == nil {
				t.Fatal("the reader must refuse the record")
			}

			// The way out: the request is ended through the service, and the store is taken again.
			if err := tc.end(s, ticket.Request.ID); err != nil {
				t.Fatal(err)
			}
			requests, err := ReadCurrent(db)
			if err != nil || len(requests) != 1 {
				t.Fatalf("the store after it: %+v, %v", requests, err)
			}
			if requests[0].Status != StatusRevoked && requests[0].Status != StatusExpired {
				t.Errorf("the request must have ended: %+v", requests[0])
			}
			if err := ValidRecord(requests[0]); err != nil {
				t.Errorf("a record that ended is taken: %v", err)
			}
		})
	}
}

// damagePayload changes a stored request in its payload alone, the way a swap does, and leaves
// the columns the swap never writes as they are.
func damagePayload(t *testing.T, store *SQLiteStore, id string, change func(*Request)) {
	t.Helper()
	r, err := store.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	change(&r)
	if err := store.CompareAndSwap(id, r.Status, r); err != nil {
		t.Fatal(err)
	}
}

// A refusal says which request it is about and what is wrong with it, as data and not only as
// text: a listing of the store shows the reason next to the request.
func TestARefusalNamesTheRequestAndTheReasonAsData(t *testing.T) {
	active := everyRecordTheLifecycleWrites(t)["ACTIVE"]
	r := active
	r.ApprovedBy = ""
	err := ValidRecord(r)
	var refused *InvalidRecord
	if !errors.As(err, &refused) {
		t.Fatalf("want a refusal that names the request and the reason, got %v", err)
	}
	if !errors.Is(err, ErrInvalidInput) {
		t.Errorf("a refusal is an ErrInvalidInput, got %v", err)
	}
	if refused.Request != r.ID || refused.Device != r.DeviceID || refused.Reason != "approval is not evidence the service records" {
		t.Errorf("want the request, the device and what is wrong with it, got %+v", *refused)
	}
	want := ErrInvalidInput.Error() + ": request " + strconv.Quote(r.ID) + " of device " + strconv.Quote(r.DeviceID) + ": approval is not evidence the service records"
	if err.Error() != want {
		t.Errorf("the text of a refusal:\n got %q\nwant %q", err, want)
	}
	// A record the lifecycle wrote is not refused with anything.
	if err := ValidRecord(active); err != nil {
		t.Errorf("the ACTIVE record as the lifecycle wrote it: %v", err)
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
