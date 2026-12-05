package enrollment

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// ReadCurrent is what a command that only inspects the store reads: every request of a database
// that is at the current schema version, as the store leaves it, from one state of the store.

// The schema as Init writes it, from the statements themselves.
var (
	currentTableDDL  = "CREATE TABLE " + enrollmentTable + " " + requestColumns
	currentMarkerDDL = strings.Replace(createVersionSQL, "main.", "", 1)
	currentAuditDDL  = strings.Replace(createAuditSQL, "main.", "", 1)
)

// aDatabaseWith builds a database from raw DDL and leaves it closed.
func aDatabaseWith(t *testing.T, ddl ...string) string {
	t.Helper()
	path := sqlitePath(t)
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, statement := range ddl {
		if _, err := raw.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	return path
}

func readThroughReadOnly(t *testing.T, path string) ([]Request, error) {
	t.Helper()
	db, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	return ReadCurrent(db)
}

// initThroughReadOnly is Init's own verdict on a database, taken read-only. SQLite lets a
// transaction that writes nothing begin on a read-only connection, so Init succeeds exactly
// when it has nothing to write: the database is as the current schema leaves it. On any other
// database it fails, on its own refusal or at its first write.
func initThroughReadOnly(t *testing.T, path string) error {
	t.Helper()
	db, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return store.Init()
}

// fileModTime is when the file was last changed.
func fileModTime(t *testing.T, path string) (at time.Time) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.ModTime()
}

// The marker says 3, the request table has two columns, and nothing else is wrong. Enumerating
// IDs would succeed on it, no row would ever be read, and the answer would be an empty store.
func TestReadCurrentRefusesAMarkerOverAnIncompleteTable(t *testing.T) {
	path := aDatabaseWith(t,
		`CREATE TABLE mrsn_enrollment_requests (id TEXT PRIMARY KEY NOT NULL, created_at TEXT NOT NULL)`,
		currentMarkerDDL, `INSERT INTO mrsn_enrollment_schema_version VALUES (3)`,
	)
	before, beforeAt := fileDigest(t, path), fileModTime(t, path)
	requests, err := readThroughReadOnly(t, path)
	if err == nil || requests != nil || !strings.Contains(err.Error(), "the enrollment request table is missing or is not the table the store writes") {
		t.Errorf("want an error about the request table and no list, got %+v, %v", requests, err)
	}
	if err := initThroughReadOnly(t, path); err == nil {
		t.Error("Init refuses this database too: a reader must not take what the service does not")
	}
	if after, afterAt := fileDigest(t, path), fileModTime(t, path); after != before || !afterAt.Equal(beforeAt) {
		t.Error("the file changed")
	}
}

// notCurrentDatabases is a database for each way a database is not one Init leaves alone, and
// what a reader says of it.
func notCurrentDatabases() map[string]struct {
	ddl  []string
	want string
} {
	const marker3 = `INSERT INTO mrsn_enrollment_schema_version VALUES (3)`
	return map[string]struct {
		ddl  []string
		want string
	}{
		"never initialized": {
			[]string{currentTableDDL},
			"no enrollment schema: the database was never initialized"},
		"no enrollment database at all": {
			[]string{`CREATE TABLE other (id TEXT PRIMARY KEY NOT NULL)`},
			"no enrollment schema: the database was never initialized"},
		"an earlier version": {
			[]string{currentTableDDL, currentMarkerDDL, `INSERT INTO mrsn_enrollment_schema_version VALUES (2)`, enrollmentIndexSQL},
			"enrollment schema version 2, and this reader reads version 3: upgrade it with the enrollment service"},
		"a version nothing knows": {
			[]string{currentTableDDL, currentMarkerDDL, `INSERT INTO mrsn_enrollment_schema_version VALUES (7)`, enrollmentIndexSQL},
			"enrollment schema version 7, and this reader reads version 3: upgrade it with the enrollment service"},
		"the marker says 0": {
			[]string{currentTableDDL, currentMarkerDDL, `INSERT INTO mrsn_enrollment_schema_version VALUES (0)`, enrollmentIndexSQL},
			"enrollment schema version 0, and this reader reads version 3: upgrade it with the enrollment service"},
		"a marker table of another shape": {
			[]string{currentTableDDL, `CREATE TABLE mrsn_enrollment_schema_version (version INTEGER PRIMARY KEY NOT NULL, note TEXT NOT NULL)`, `INSERT INTO mrsn_enrollment_schema_version VALUES (3, 'x')`, enrollmentIndexSQL},
			"unrecognized enrollment schema version table"},
		"two rows in the marker": {
			[]string{currentTableDDL, currentMarkerDDL, `INSERT INTO mrsn_enrollment_schema_version VALUES (2), (3)`, enrollmentIndexSQL},
			"expected one enrollment schema version row, found 2"},
		"no row in the marker": {
			[]string{currentTableDDL, currentMarkerDDL, enrollmentIndexSQL},
			"expected one enrollment schema version row, found 0"},
		"a request table of an unexpected shape": {
			[]string{`CREATE TABLE mrsn_enrollment_requests (id TEXT PRIMARY KEY NOT NULL, status TEXT NOT NULL)`, currentMarkerDDL, marker3},
			"the enrollment request table is missing or is not the table the store writes"},
		"no request table": {
			[]string{currentMarkerDDL, marker3},
			"the enrollment request table is missing or is not the table the store writes"},
		"no audit table": {
			[]string{currentTableDDL, currentMarkerDDL, marker3, enrollmentIndexSQL},
			"the enrollment audit table is missing or is not the table the store writes"},
		"an audit table of another shape": {
			[]string{currentTableDDL, currentMarkerDDL, marker3, enrollmentIndexSQL, `CREATE TABLE mrsn_enrollment_legacy_audit (id TEXT PRIMARY KEY NOT NULL, note TEXT NOT NULL)`},
			"the enrollment audit table is missing or is not the table the store writes"},
		"no expiry index": {
			[]string{currentTableDDL, currentMarkerDDL, marker3, currentAuditDDL},
			"the enrollment expiry index is missing"},
		"an expiry index of another definition": {
			[]string{currentTableDDL, currentMarkerDDL, marker3, currentAuditDDL, `CREATE INDEX idx_mrsn_enrollment_status_expiry ON mrsn_enrollment_requests(status)`},
			"unexpected definition for the enrollment expiry index"},
		"a trigger on the marker table": {
			[]string{currentTableDDL, currentMarkerDDL, marker3, currentAuditDDL, enrollmentIndexSQL, `CREATE TRIGGER marker_trigger BEFORE UPDATE ON mrsn_enrollment_schema_version BEGIN SELECT 1; END`},
			"unexpected trigger on mrsn_enrollment_schema_version"},
	}
}

// A database that is not one Init leaves alone is not read: its version, its marker table, its
// request table, its audit table and its index are checked as Init checks them. The refusals
// are Init's own. On every one of these databases Init fails as well, taken read-only, where it
// succeeds exactly on a database that it has nothing to write to. Each refusal leaves the file
// as it found it.
func TestReadCurrentRefusesADatabaseThatIsNotAsInitLeavesIt(t *testing.T) {
	for name, tc := range notCurrentDatabases() {
		t.Run(name, func(t *testing.T) {
			path := aDatabaseWith(t, tc.ddl...)
			before, beforeAt := fileDigest(t, path), fileModTime(t, path)
			requests, err := readThroughReadOnly(t, path)
			if err == nil || requests != nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want an error saying %q and no list, got %+v, %v", tc.want, requests, err)
			}
			if err := initThroughReadOnly(t, path); err == nil {
				t.Error("Init has nothing to write to this database, so the reader refused a store the service would have taken")
			}
			if after, afterAt := fileDigest(t, path), fileModTime(t, path); after != before || !afterAt.Equal(beforeAt) {
				t.Error("the file changed")
			}
		})
	}
}

// List is ReadCurrent on the store's own database, the gate on the schema included. A caller
// that lists a store and compares what it holds has no way around the gate: the listing of a
// store refuses every database the reader refuses, and says the same of it.
func TestListRefusesWhatReadCurrentRefuses(t *testing.T) {
	for name, tc := range notCurrentDatabases() {
		t.Run(name, func(t *testing.T) {
			db, err := OpenSQLiteReadOnly(aDatabaseWith(t, tc.ddl...))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			store, err := NewSQLiteStore(db)
			if err != nil {
				t.Fatal(err)
			}
			if requests, err := store.List(); err == nil || requests != nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want List to refuse the database as ReadCurrent does, got %+v, %v", requests, err)
			}
		})
	}
}

// Through the read-only connection, rows put into the table with Create are read as Get reads
// them, as they are stored, and nothing is written: not the bytes of the file, not its
// modification time.
func TestReadCurrentReadsARowAsItIsStored(t *testing.T) {
	path := sqlitePath(t)
	service, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := NewSQLiteStore(service)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Init(); err != nil {
		t.Fatal(err)
	}
	want := listedRequests(testNow())
	for _, r := range want {
		if err := writer.Create(r); err != nil {
			t.Fatal(err)
		}
	}
	service.Close()
	before, beforeAt := fileDigest(t, path), fileModTime(t, path)

	requests, err := readThroughReadOnly(t, path)
	if err != nil {
		t.Fatalf("ReadCurrent: %v", err)
	}
	assertListed(t, requests, nil, requestLister(want), want)
	if after, afterAt := fileDigest(t, path), fileModTime(t, path); after != before || !afterAt.Equal(beforeAt) {
		t.Error("the file changed")
	}
	// The other side of the rule: a database at the current schema, with rows in it, is one that
	// Init has nothing to write to, and one this reader takes.
	if err := initThroughReadOnly(t, path); err != nil {
		t.Errorf("a database at the current schema is one Init leaves alone: %v", err)
	}

	if _, err := ReadCurrent(nil); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("without a connection: want ErrInvalidInput, got %v", err)
	}
	closed, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if _, err := ReadCurrent(closed); err == nil {
		t.Error("a closed database must be an error")
	}
}

// A store that Init upgraded is read like one born at the current version. Init rebuilds the
// request table on the way, so what it leaves behind has to be what ReadCurrent accepts. And
// what the migration makes of an old row has to be a record ValidRecord accepts: a store with a
// history is the normal case, and a reader that refused it would refuse every real store.
func TestReadCurrentReadsAStoreThatInitUpgraded(t *testing.T) {
	// One row of each live status the migration keeps when its evidence is whole, one it ends for
	// want of evidence, and two it quarantines: an activation and a setup key it cannot verify.
	development := func(t *testing.T, db *sql.DB) map[string]Status {
		t.Helper()
		for _, status := range []Status{StatusPending, StatusApproved, StatusProvisioning} {
			seedDevelopmentSQLite(t, db, developmentEnrollmentRequest(string(status), status), "", nil)
		}
		active := developmentEnrollmentRequest("active", StatusActive)
		seedDevelopmentSQLite(t, db, active, active.SubstrateSetupKeyID, nil)
		seedDevelopmentSQLite(t, db, developmentEnrollmentRequest("revoked", StatusRevoked), "", nil)
		noApproval := developmentEnrollmentRequest("no-approval", StatusApproved)
		noApproval.ApprovedAt, noApproval.ApprovedBy, noApproval.ApprovedRoles = nil, "", nil
		seedDevelopmentSQLite(t, db, noApproval, "", nil)
		payloadOnly := developmentEnrollmentRequest("payload-only-binding", StatusApproved)
		payloadOnly.SubstrateSetupKeyID = "old-key"
		seedDevelopmentSQLite(t, db, payloadOnly, "", nil)
		// Issued at no time, by a caller that handed the service none.
		noIssueTime := developmentEnrollmentRequest("no-issue-time", StatusPending)
		noIssueTime.CreatedAt, noIssueTime.ExpiresAt = time.Time{}, time.Time{}.Add(time.Hour)
		seedDevelopmentSQLite(t, db, noIssueTime, "", nil)
		return map[string]Status{
			"PENDING": StatusPending, "APPROVED": StatusApproved, "PROVISIONING": StatusProvisioning,
			"active": StatusLegacyReconciliation, "revoked": StatusRevoked,
			"no-approval": StatusExpired, "payload-only-binding": StatusLegacyReconciliation,
			"no-issue-time": StatusExpired,
		}
	}
	cases := map[string]struct {
		// seed leaves an old store behind, and says which status each row has after the upgrade.
		seed func(t *testing.T, db *sql.DB) map[string]Status
	}{
		"an unversioned development snapshot": {func(t *testing.T, db *sql.DB) map[string]Status {
			execSQLiteFixture(t, db, developmentSQLiteSchema)
			execSQLiteFixture(t, db, baselineSQLiteIndex)
			return development(t, db)
		}},
		// Version 1 with the name in quotes, which is what a rebuild of the table leaves.
		"version 1": {func(t *testing.T, db *sql.DB) map[string]Status {
			version1SQLiteFixture(t, db, `CREATE TABLE "mrsn_enrollment_requests" `+requestColumns)
			return development(t, db)
		}},
		"version 2": {func(t *testing.T, db *sql.DB) map[string]Status {
			version1SQLiteFixture(t, db, createTableSQL)
			execSQLiteFixture(t, db, createAuditSQL)
			execSQLiteFixture(t, db, `UPDATE mrsn_enrollment_schema_version SET version = 2`)
			return development(t, db)
		}},
		// The baseline kept no device key and no setup key, so nothing live could be verified.
		"the exact baseline": {func(t *testing.T, db *sql.DB) map[string]Status {
			execSQLiteFixture(t, db, baselineSQLiteSchema)
			execSQLiteFixture(t, db, baselineSQLiteIndex)
			base := time.Date(2026, 12, 3, 13, 0, 0, 0, time.UTC)
			for _, row := range []struct{ id, status, peer string }{
				{"pending", "PENDING", ""}, {"approved", "APPROVED", ""}, {"consumed", "CONSUMED", "legacy-peer"},
				{"rejected", "REJECTED", ""}, {"revoked", "REVOKED", ""},
			} {
				seedBaselineSQLite(t, db, row.id, row.status, base, row.peer)
			}
			return map[string]Status{
				"pending": StatusExpired, "approved": StatusExpired, "consumed": StatusLegacyReconciliation,
				"rejected": StatusRejected, "revoked": StatusRevoked,
			}
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := sqlitePath(t)
			service, err := OpenSQLite(path)
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			store, err := NewSQLiteStore(service)
			if err != nil {
				t.Fatal(err)
			}
			want := tc.seed(t, service)
			// Before the upgrade, neither read takes the old store. Its rows are all there, an
			// ACTIVE one among them: the row a comparison must not take as evidence, because the
			// migration quarantines it.
			if requests, err := store.List(); err == nil || requests != nil {
				t.Errorf("List must refuse the store before the upgrade, got %+v, %v", requests, err)
			}
			if requests, err := ReadCurrent(service); err == nil || requests != nil {
				t.Errorf("ReadCurrent must refuse the store before the upgrade, got %+v, %v", requests, err)
			}
			if err := store.Init(); err != nil {
				t.Fatalf("the upgrade: %v", err)
			}
			service.Close()

			requests, err := readThroughReadOnly(t, path)
			if err != nil {
				t.Fatalf("ReadCurrent after the upgrade: %v", err)
			}
			if err := initThroughReadOnly(t, path); err != nil {
				t.Errorf("Init has nothing to write to the store it upgraded: %v", err)
			}
			if len(requests) != len(want) {
				t.Fatalf("read %d requests, the upgraded store has %d", len(requests), len(want))
			}
			for _, r := range requests {
				if got, ok := want[r.ID]; !ok || got != r.Status {
					t.Errorf("%s: status %s after the upgrade, want %s", r.ID, r.Status, got)
				}
				if err := ValidRecord(r); err != nil {
					t.Errorf("the upgrade left a record the reader refuses: %v", err)
				}
			}
		})
	}
}

// A row the migration kept can carry the actor of a transition it never reached. The old data
// named a revoker without the time of a revocation, and the migration keeps an unfinished row
// that has nothing else wrong with it. The service then takes the request on to ACTIVE, and the
// actor comes along: the activation commits the request as it is. From the upgrade to the
// activation, every record the store holds is one the reader takes. An actor with no transition
// behind it is held against none of them.
func TestARequestTheMigrationKeptWithAStrayActorIsTakenThroughToActive(t *testing.T) {
	path := sqlitePath(t)
	db := openSQLite(t, path)
	version1SQLiteFixture(t, db, createTableSQL)
	execSQLiteFixture(t, db, createAuditSQL)
	execSQLiteFixture(t, db, `UPDATE mrsn_enrollment_schema_version SET version = 2`)
	kept := developmentEnrollmentRequest("kept", StatusPending)
	seedDevelopmentSQLite(t, db, kept, "", map[string]json.RawMessage{"revoked_by": json.RawMessage(`"someone"`)})
	store, err := NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	// The migration kept the row unfinished, actor and all, and the reader takes it as it is.
	got, err := store.Get(kept.ID)
	if err != nil || got.Status != StatusPending || got.RevokedBy != "someone" {
		t.Fatalf("after the upgrade: %+v, %v", got, err)
	}
	if err := ValidRecord(got); err != nil {
		t.Fatalf("an unfinished row the migration kept: %v", err)
	}

	// The service takes the request on: approved, redeemed, bound and activated.
	s, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	at := kept.CreatedAt
	if _, err := s.Approve(kept.ID, kept.DeviceKeyFingerprint, owner, at.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Consume(kept.ID, "token-kept", consumeSignature(kept.ID, "token-kept"), at.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSetupKey(kept.ID, "kept-key"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkActive(kept.ID, "kept-peer", at.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, err = store.Get(kept.ID); err != nil || got.Status != StatusActive || got.RevokedBy != "someone" {
		t.Fatalf("after the activation: %+v, %v", got, err)
	}
	if err := ValidRecord(got); err != nil {
		t.Errorf("the service wrote this record, and the reader has to take it: %v", err)
	}
	if requests, err := ReadCurrent(db); err != nil || len(requests) != 1 || ValidRecord(requests[0]) != nil {
		t.Errorf("the store the service wrote must reconcile: %+v, %v", requests, err)
	}
}

// The checks of the schema and the reading of the rows are one read, through the entry the
// command calls. Between the two halves of a read the store is changed on another connection,
// and the read still returns the state the schema was checked in. Were the two halves two
// transactions, the rows would be the changed ones, read under a check of the store as it was
// before.
func TestReadCurrentChecksTheSchemaAndReadsTheRowsInOneState(t *testing.T) {
	path := sqlitePath(t)
	service, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	writer, err := NewSQLiteStore(service)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Init(); err != nil {
		t.Fatal(err)
	}
	for _, r := range []Request{testRequest("r1", StatusActive), testRequest("r2", StatusRevoked)} {
		if err := writer.Create(r); err != nil {
			t.Fatal(err)
		}
	}
	other, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	changer, err := NewSQLiteStore(other)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	changed := false
	betweenSchemaAndRows = func() {
		current, err := changer.Get("r1")
		if err != nil {
			t.Fatal(err)
		}
		current.Status = StatusRevoked
		if err := changer.CompareAndSwap("r1", StatusActive, current); err != nil {
			t.Fatal(err)
		}
		changed = true
	}
	t.Cleanup(func() { betweenSchemaAndRows = nil })

	statuses := func(requests []Request) map[string]Status {
		got := map[string]Status{}
		for _, r := range requests {
			got[r.ID] = r.Status
		}
		return got
	}
	requests, err := ReadCurrent(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("the store was not changed inside the read: nothing was tested")
	}
	if got := statuses(requests); len(requests) != 2 || got["r1"] != StatusActive || got["r2"] != StatusRevoked {
		t.Errorf("the read must return the state it began in, the one its schema was checked in: %+v", requests)
	}
	// The store did change: a read that begins now sees it.
	betweenSchemaAndRows = nil
	if requests, err = ReadCurrent(reader); err != nil || len(requests) != 2 || statuses(requests)["r1"] != StatusRevoked {
		t.Errorf("a later read sees the changed store: %+v, %v", requests, err)
	}
}

// The same guarantee through the entry the command calls, and not only through the mechanism
// under it: whatever is committed to the store meanwhile, one ReadCurrent returns one state of
// it. On another connection, through the store the service writes with, two rows are flipped
// between two states, r1 active with r2 revoked and the other way round, through a moment in
// which both are revoked. The two requests are never active together, so no read may return them
// so. A run in which the reads never met a change would conclude nothing, so the test looks for
// that first.
func TestReadCurrentUnderAStoreThatChanges(t *testing.T) {
	path := sqlitePath(t)
	service, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	writer, err := NewSQLiteStore(service)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Init(); err != nil {
		t.Fatal(err)
	}
	for _, r := range []Request{testRequest("r1", StatusActive), testRequest("r2", StatusRevoked)} {
		if err := writer.Create(r); err != nil {
			t.Fatal(err)
		}
	}
	reader, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		flip := func(id string, from, to Status) error {
			r, err := writer.Get(id)
			if err != nil {
				return err
			}
			r.Status = to
			return writer.CompareAndSwap(id, from, r)
		}
		for {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			for _, step := range []struct {
				id       string
				from, to Status
			}{{"r1", StatusActive, StatusRevoked}, {"r2", StatusRevoked, StatusActive}, {"r2", StatusActive, StatusRevoked}, {"r1", StatusRevoked, StatusActive}} {
				if err := flip(step.id, step.from, step.to); err != nil {
					done <- err
					return
				}
			}
		}
	}()
	type state struct{ r1, r2 Status }
	seen := map[state]bool{}
	var together int
	read := func(i int) {
		t.Helper()
		requests, err := ReadCurrent(reader)
		if err != nil {
			close(stop)
			t.Fatalf("read %d: %v", i, err)
		}
		got := state{}
		for _, r := range requests {
			if r.ID == "r1" {
				got.r1 = r.Status
			} else if r.ID == "r2" {
				got.r2 = r.Status
			}
		}
		if len(requests) != 2 {
			close(stop)
			t.Fatalf("read %d: want both requests, got %+v", i, requests)
		}
		seen[got] = true
		if got.r1 == StatusActive && got.r2 == StatusActive {
			together++
		}
	}
	// That the reads met the changes at all: go on until the store was seen in two states.
	deadline := time.Now().Add(10 * time.Second)
	for i := 0; len(seen) < 2; i++ {
		select {
		case err := <-done:
			t.Fatalf("the store stopped changing under the reads: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			close(stop)
			t.Fatal("the reads never met a change of the store in ten seconds: nothing was tested")
		}
		read(i)
	}
	const reads = 200
	for i := 0; i < reads; i++ {
		read(i)
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if together != 0 {
		t.Errorf("%d reads returned two requests as ACTIVE together that never were: a read is not one state of the store", together)
	}
	t.Logf("%d reads after the store was first seen changing, in %d states", reads, len(seen))
}

type requestLister []Request

func (l requestLister) List() ([]Request, error) { return []Request(l), nil }
func (l requestLister) Get(id string) (Request, error) {
	for _, r := range l {
		if r.ID == id {
			return r, nil
		}
	}
	return Request{}, ErrNotFound
}
func (requestLister) Create(Request) error { return errors.New("not written") }
func (requestLister) CompareAndSwap(string, Status, Request) error {
	return errors.New("not written")
}
func (requestLister) BindSetupKey(string, Status, string) error { return errors.New("not written") }

// The read transaction of a listing read is begun as a read-only one, whatever the connection is
// set to. A connection configured to begin its transactions with the write lock held (_txlock)
// would otherwise hold that lock for the whole read, and the service, writing through such a
// connection, would wait on a read of its own store.
func TestAReadTakesNoWriteLockHoweverTheConnectionBeginsTransactions(t *testing.T) {
	path := sqlitePath(t)
	// The connection the read is taken through: set to begin with the write lock held.
	immediate, err := sql.Open("sqlite", sqliteURI(path, "_txlock=immediate&"+sqliteOpenOptions))
	if err != nil {
		t.Fatal(err)
	}
	defer immediate.Close()
	store, err := NewSQLiteStore(immediate)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(testRequest("r1", StatusPending)); err != nil {
		t.Fatal(err)
	}
	// The service's connection, with a short wait for the lock, so that a refused write is
	// refused at once.
	service, err := sql.Open("sqlite", sqliteURI(path, "_busy_timeout=100"))
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	writer, err := NewSQLiteStore(service)
	if err != nil {
		t.Fatal(err)
	}

	// That the setting takes: a transaction begun the plain way holds the write lock.
	tx, err := immediate.Begin()
	if err != nil {
		t.Fatal(err)
	}
	err = writer.Create(testRequest("r2", StatusPending))
	_ = tx.Rollback()
	if err == nil {
		t.Fatal("a plain Begin on this connection holds no write lock: the test would show nothing")
	}

	// The read: it takes its snapshot, a write goes through while it is open, and the open read
	// still shows the state it began with.
	err = inOneRead(immediate, func(ctx context.Context, q queryer) error {
		before, err := readAll(ctx, q)
		if err != nil {
			return err
		}
		if err := writer.Create(testRequest("r3", StatusPending)); err != nil {
			return fmt.Errorf("a write while the read is open: %w", err)
		}
		after, err := readAll(ctx, q)
		if err != nil {
			return err
		}
		if len(before) != 1 || len(after) != 1 {
			return fmt.Errorf("the open read must keep the state it began with: %d requests, then %d", len(before), len(after))
		}
		return nil
	})
	if err != nil {
		t.Error(err)
	}
	if got, err := store.List(); err != nil || len(got) != 2 {
		t.Errorf("the store must hold r1 and r3, and not r2, whose write the lock refused: %+v, %v", got, err)
	}
}

// Everything a command reads is one state of the store. The rows come from one statement, and
// the schema checks and that statement share one read transaction. This shows the mechanism the
// transaction gives: while a read is open, the service can change, add and remove requests, and
// the open read keeps the state it began with; a read that begins afterwards sees the new state.
func TestAnOpenReadKeepsTheStateItBeganWith(t *testing.T) {
	path := sqlitePath(t)
	service, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	writer, err := NewSQLiteStore(service)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Init(); err != nil {
		t.Fatal(err)
	}
	if err := writer.Create(testRequest("r1", StatusPending)); err != nil {
		t.Fatal(err)
	}
	// A second handle: what the enrollment service writes through.
	other, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	changer, err := NewSQLiteStore(other)
	if err != nil {
		t.Fatal(err)
	}

	tx, err := service.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ctx := context.Background()
	before, err := readAll(ctx, tx)
	if err != nil || len(before) != 1 || before[0].Status != StatusPending {
		t.Fatalf("first read: %+v, %v", before, err)
	}
	// The service revokes r1 and creates r2 while the read is open.
	current := before[0]
	current.Status = StatusRevoked
	if err := changer.CompareAndSwap("r1", StatusPending, current); err != nil {
		t.Fatal(err)
	}
	if err := changer.Create(testRequest("r2", StatusActive)); err != nil {
		t.Fatal(err)
	}
	// The open read still sees the state it began with: r1 pending, and no r2.
	again, err := readAll(ctx, tx)
	if err != nil || len(again) != 1 || again[0].ID != "r1" || again[0].Status != StatusPending {
		t.Errorf("an open read must keep the state it began with: %+v, %v", again, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	// A read that begins now sees the new state, whole: r1 revoked and r2 active.
	now, err := writer.List()
	if err != nil || len(now) != 2 {
		t.Fatalf("a later read: %+v, %v", now, err)
	}
	if now[0].ID != "r1" || now[0].Status != StatusRevoked || now[1].ID != "r2" || now[1].Status != StatusActive {
		t.Errorf("a later read sees the new state: %+v", now)
	}
}

// A regression of the refactor that made Init read the marker through a shared function. A
// marker table whose one row says 0 is a version nothing supports, and Init refused it at once
// when it branched on the marker's existence. Reading 0 as "no marker" sent Init down the path
// for a database that was never versioned.
func TestInitRefusesAMarkerThatSaysVersionZero(t *testing.T) {
	for name, extra := range map[string][]string{
		"without a trigger":                  nil,
		"with a trigger on the marker table": {`CREATE TRIGGER marker_trigger BEFORE UPDATE ON mrsn_enrollment_schema_version BEGIN SELECT 1; END`},
	} {
		t.Run(name, func(t *testing.T) {
			path := aDatabaseWith(t, append([]string{currentTableDDL, currentMarkerDDL, `INSERT INTO mrsn_enrollment_schema_version VALUES (0)`, enrollmentIndexSQL}, extra...)...)
			service, err := OpenSQLite(path)
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			store, err := NewSQLiteStore(service)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Init(); err == nil || !strings.Contains(err.Error(), "unsupported enrollment schema version: 0") {
				t.Errorf("want the unsupported version refused at once, got %v", err)
			}
			// A refused Init leaves the database as it was.
			var version, archives int
			if err := service.QueryRow(`SELECT version FROM mrsn_enrollment_schema_version`).Scan(&version); err != nil || version != 0 {
				t.Errorf("the marker must be as it was: version %d, %v", version, err)
			}
			if err := service.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'mrsn_enrollment_legacy_audit'`).Scan(&archives); err != nil || archives != 0 {
				t.Errorf("a refused Init must leave no migration table behind: %d, %v", archives, err)
			}
		})
	}
}

// The two side files of a WAL database, next to it: the write-ahead log and its index.
func sideFiles(t *testing.T, path string) string {
	t.Helper()
	var present []string
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); err == nil {
			present = append(present, suffix)
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if len(present) == 0 {
		return "none"
	}
	return strings.Join(present, " ")
}
