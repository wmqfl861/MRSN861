// Package enrollmenttest writes enrollment records through the enrollment service, for the
// tests of packages that read them. A record written any other way is not one the lifecycle
// could have written, and a reader that uses records as evidence refuses it.
package enrollmenttest

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/wmqfl861/MRSN861/internal/enrollment"
)

// Actor is the identity the owner approves, rejects and revokes under.
const Actor = "owner-passkey-1"

var start = time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)

// Records is an enrollment store with the service that writes to it: a memory store, or a
// SQLite database file as the enrollment service keeps one.
type Records struct {
	store   enrollment.Lister
	service *enrollment.Service
	db      *sql.DB // set when the records are in a file
	path    string
	keys    map[string]ed25519.PrivateKey
	written int
}

// New gives a memory store. A test that reads the store through a file wants InSQLite.
func New(t testing.TB) *Records {
	t.Helper()
	return on(t, enrollment.NewMemoryStore(), nil, "")
}

// InSQLite gives a new enrollment database, initialized as the service initializes it, in a
// directory of its own. The service writes to that file through the test.
func InSQLite(t testing.TB) *Records {
	t.Helper()
	path := filepath.Join(t.TempDir(), "enrollment.db")
	db, err := enrollment.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	store, err := enrollment.NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	return on(t, store, db, path)
}

func on(t testing.TB, store enrollment.Lister, db *sql.DB, path string) *Records {
	t.Helper()
	service, err := enrollment.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	return &Records{store: store, service: service, db: db, path: path, keys: map[string]ed25519.PrivateKey{}}
}

// Store is the store the records were written to.
func (r *Records) Store() enrollment.Lister { return r.store }

// Service is the enrollment service that wrote them.
func (r *Records) Service() *enrollment.Service { return r.service }

// Path is the file of the SQLite database, or "" for a memory store.
func (r *Records) Path() string { return r.path }

// Close closes the database, as the enrollment service does before a command reads the file.
func (r *Records) Close(t testing.TB) {
	t.Helper()
	if r.db != nil {
		if err := r.db.Close(); err != nil {
			t.Fatal(err)
		}
		r.db = nil
	}
}

// Database is the open connection to the SQLite database, for a test that has to damage what
// the service wrote. It is nil for a memory store and after Close.
func (r *Records) Database() *sql.DB { return r.db }

// All lists every record in the order of the store: the oldest first.
func (r *Records) All(t testing.TB) []enrollment.Request {
	t.Helper()
	all, err := r.store.List()
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// issue binds the device to a fresh key and a request for PEER and the roles given. Each record
// is issued a minute after the previous one, so that the store has one order.
func (r *Records) issue(t testing.TB, device string, roles []string) (enrollment.Ticket, time.Time) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r.written++
	now := start.Add(time.Duration(r.written) * time.Minute)
	requested := append([]string{"PEER"}, roles...)
	ticket, err := r.service.Issue(enrollment.Input{
		DeviceID: device, Label: "label of " + device, Region: "HK", OS: "Ubuntu 24 LTS",
		DevicePublicKey: []byte(public), RequestedRoles: requested, TTL: ttl,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	r.keys[ticket.Request.ID] = private
	return ticket, now
}

const ttl = time.Hour

// approve is the owner approving exactly the roles the device asked for, after the fingerprint.
func (r *Records) approve(t testing.TB, ticket enrollment.Ticket, now time.Time, roles []string) {
	t.Helper()
	if _, err := r.service.ApproveWithRoles(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, Actor, append([]string{"PEER"}, roles...), now); err != nil {
		t.Fatal(err)
	}
}

// redeem is the device proving that it holds the key: the token, and a signature over it.
func (r *Records) redeem(t testing.TB, ticket enrollment.Ticket, now time.Time) {
	t.Helper()
	signature := ed25519.Sign(r.keys[ticket.Request.ID], enrollment.ConsumeMessage(ticket.Request.ID, ticket.Token))
	if _, err := r.service.Consume(ticket.Request.ID, ticket.Token, signature, now); err != nil {
		t.Fatal(err)
	}
}

func (r *Records) stored(t testing.TB, id string) enrollment.Request {
	t.Helper()
	got, err := r.store.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// Pending is a request the owner has not decided on.
func (r *Records) Pending(t testing.TB, device string, roles ...string) enrollment.Request {
	t.Helper()
	ticket, _ := r.issue(t, device, roles)
	return r.stored(t, ticket.Request.ID)
}

// Approved is a request the owner approved for PEER and the roles given, not yet redeemed.
func (r *Records) Approved(t testing.TB, device string, roles ...string) enrollment.Request {
	t.Helper()
	ticket, now := r.issue(t, device, roles)
	r.approve(t, ticket, now, roles)
	return r.stored(t, ticket.Request.ID)
}

// Provisioning is a request the device redeemed; the substrate has not been provisioned yet.
func (r *Records) Provisioning(t testing.TB, device string, roles ...string) enrollment.Request {
	t.Helper()
	ticket, now := r.issue(t, device, roles)
	r.approve(t, ticket, now, roles)
	r.redeem(t, ticket, now)
	return r.stored(t, ticket.Request.ID)
}

// Active is the whole chain: issued, approved for PEER and the roles given, redeemed with the
// device key, bound to a setup key and activated with the peer the orchestrator observed.
func (r *Records) Active(t testing.TB, device string, roles ...string) enrollment.Request {
	t.Helper()
	ticket, now := r.issue(t, device, roles)
	r.approve(t, ticket, now, roles)
	r.redeem(t, ticket, now)
	if _, err := r.service.SetSetupKey(ticket.Request.ID, "setup-key-"+device); err != nil {
		t.Fatal(err)
	}
	if _, err := r.service.MarkActive(ticket.Request.ID, "peer-"+device, now); err != nil {
		t.Fatal(err)
	}
	return r.stored(t, ticket.Request.ID)
}

// Revoked is a device that was active and whose approval the owner withdrew. Nothing removes
// the substrate resources here, so the service reports that the cleanup did not run; the
// withdrawal itself is on record.
func (r *Records) Revoked(t testing.TB, device string, roles ...string) enrollment.Request {
	t.Helper()
	ticket, now := r.issue(t, device, roles)
	r.approve(t, ticket, now, roles)
	r.redeem(t, ticket, now)
	if _, err := r.service.SetSetupKey(ticket.Request.ID, "setup-key-"+device); err != nil {
		t.Fatal(err)
	}
	if _, err := r.service.MarkActive(ticket.Request.ID, "peer-"+device, now); err != nil {
		t.Fatal(err)
	}
	if _, err := r.service.Revoke(ticket.Request.ID, Actor, now); err != nil && !errors.Is(err, enrollment.ErrCleanupFailed) {
		t.Fatal(err)
	}
	return r.stored(t, ticket.Request.ID)
}

// Expired is a request the owner let pass its deadline.
func (r *Records) Expired(t testing.TB, device string, roles ...string) enrollment.Request {
	t.Helper()
	ticket, now := r.issue(t, device, roles)
	if _, err := r.service.Expire(ticket.Request.ID, now.Add(2*ttl)); err != nil {
		t.Fatal(err)
	}
	return r.stored(t, ticket.Request.ID)
}

// Rejected is a request the owner refused.
func (r *Records) Rejected(t testing.TB, device string, roles ...string) enrollment.Request {
	t.Helper()
	ticket, now := r.issue(t, device, roles)
	if _, err := r.service.Reject(ticket.Request.ID, Actor, now); err != nil {
		t.Fatal(err)
	}
	return r.stored(t, ticket.Request.ID)
}

// Quarantined is what the migration makes of a record that reached it with substrate
// references: the record as it was, with the status of the quarantine. The service has no
// transition to that status, so the store is written as the migration would write it.
func (r *Records) Quarantined(t testing.TB, device string, roles ...string) enrollment.Request {
	t.Helper()
	record := r.Active(t, device, roles...)
	record.Status = enrollment.StatusLegacyReconciliation
	if err := r.store.CompareAndSwap(record.ID, enrollment.StatusActive, record); err != nil {
		t.Fatal(err)
	}
	return r.stored(t, record.ID)
}

// Broken is the record with one field changed, for a reader that must refuse a record the
// lifecycle could not have written. The record it is given is not changed.
func Broken(r enrollment.Request, change func(*enrollment.Request)) enrollment.Request {
	change(&r)
	return r
}
