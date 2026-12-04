package enrollment

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSQLiteStoreRequiresDatabase(t *testing.T) {
	if _, err := NewSQLiteStore(nil); err == nil {
		t.Fatal("expected nil database to be rejected")
	}
}

func sqlitePath(t *testing.T) string { return filepath.Join(t.TempDir(), "enrollment.db") }

// openSQLite opens a temporary database through OpenSQLite, the path the application
// takes, and closes it with the test.
func openSQLite(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func TestOpenSQLiteConfiguresTheConnection(t *testing.T) {
	path := sqlitePath(t)
	db := openSQLite(t, path)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the database was not created at the given path: %v", err)
	}
	for pragma, want := range map[string]string{
		"journal_mode": "wal",   // readers do not block the writer and vice versa
		"busy_timeout": "10000", // a writer waits for the lock instead of failing at once
		"synchronous":  "2",     // left at the default: every commit is flushed to disk
	} {
		var got string
		if err := db.QueryRow(`PRAGMA ` + pragma).Scan(&got); err != nil || got != want {
			t.Errorf("PRAGMA %s = %q, %v; want %q", pragma, got, err, want)
		}
	}
	store, err := NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Init(); err != nil {
		t.Fatal(err)
	}
	want := testRequest("r1", StatusPending)
	if err = store.Create(want); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get("r1")
	if err != nil {
		t.Fatal(err)
	}
	assertSameRequest(t, got, want)
}

func TestOpenSQLiteRejectsUnusablePaths(t *testing.T) {
	asDirectory := filepath.Join(t.TempDir(), "enrollment.db")
	if err := os.Mkdir(asDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "   ", filepath.Join(t.TempDir(), "missing", "enrollment.db"), asDirectory} {
		db, err := OpenSQLite(path)
		if err == nil || db != nil {
			t.Errorf("OpenSQLite(%q) = %v, %v", path, db, err)
			if db != nil {
				db.Close()
			}
		}
	}
}

// A '#' or a space in the path must end up in the file name, not in the connection
// parameters or in a fragment.
func TestOpenSQLiteKeepsSpecialCharactersInThePath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "enroll ment#50%", "ünïcode-域")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "enrollment.db")
	store, err := NewSQLiteStore(openSQLite(t, path))
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Init(); err != nil {
		t.Fatal(err)
	}
	if err = store.Create(testRequest("r1", StatusPending)); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatalf("the database was not created at the given path: %v", err)
	}
}

func TestOpenSQLiteResolvesRelativePaths(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir("data", 0o755); err != nil {
		t.Fatal(err)
	}
	openSQLite(t, filepath.Join("data", "enrollment.db"))
	if _, err := os.Stat(filepath.Join(dir, "data", "enrollment.db")); err != nil {
		t.Fatalf("the database was not created below the working directory: %v", err)
	}
}

func newSQLiteStore(t *testing.T) (*SQLiteStore, *sql.DB) {
	t.Helper()
	db := openSQLite(t, sqlitePath(t))
	store, err := NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Init(); err != nil {
		t.Fatal(err)
	}
	return store, db
}

func openSQLiteRaceStores(t *testing.T, path string, n int) []*SQLiteStore {
	t.Helper()
	stores := make([]*SQLiteStore, n)
	for i := range stores {
		db := openSQLite(t, path)
		db.SetMaxOpenConns(1) // one independently connected writer per competitor
		store, err := NewSQLiteStore(db)
		if err != nil {
			t.Fatal(err)
		}
		stores[i] = store
	}
	return stores
}

func raceSQLiteCalls(n int, call func(i int) error) []error {
	var ready, done sync.WaitGroup
	ready.Add(n)
	done.Add(n)
	start := make(chan struct{})
	results := make([]error, n)
	for i := range results {
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			results[i] = call(i)
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()
	return results
}

func testRequest(id string, st Status) Request {
	pub, _ := testKey()
	r := Request{ID: id, DeviceID: device + "-" + id, Label: "cn-dynamic-01", Region: "MAINLAND_CHINA", OS: "Ubuntu 24 LTS", RequestedRoles: []string{"PEER"}, Status: st, CreatedAt: testNow(), ExpiresAt: testNow().Add(time.Hour), TokenHash: sha256.Sum256([]byte("token-" + id))}
	copy(r.DevicePublicKey[:], pub)
	return r
}

func assertSameRequest(t *testing.T, got, want Request) {
	t.Helper()
	a, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) || got.TokenHash != want.TokenHash {
		t.Fatalf("got  %s\nwant %s", a, b)
	}
}

func TestSQLiteStoreInitCreatesSchema(t *testing.T) {
	db := openSQLite(t, sqlitePath(t))
	store, err := NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // Init is safe to repeat on an existing database
		if err = store.Init(); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.Query(`PRAGMA table_info(mrsn_enrollment_requests)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns := map[string][2]int{} // name -> notnull, pk
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt any
		if err = rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		columns[name] = [2]int{notnull, pk}
	}
	if len(columns) != 7 {
		t.Fatalf("columns = %v", columns)
	}
	// SQLite allows NULL in a TEXT PRIMARY KEY unless the column is also NOT NULL.
	if got := columns["id"]; got != [2]int{1, 1} {
		t.Fatalf("id column (notnull, pk) = %v", got)
	}
	for _, name := range []string{"status", "payload_json", "token_hash", "expires_at", "created_at", "substrate_setup_key_id"} {
		if got := columns[name]; got != [2]int{1, 0} {
			t.Errorf("%s column (notnull, pk) = %v", name, got)
		}
	}
	var indexes int
	if err = db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_mrsn_enrollment_status_expiry'`).Scan(&indexes); err != nil || indexes != 1 {
		t.Fatalf("expiry index count = %d, %v", indexes, err)
	}
}

// Exact DDL and timestamp layout from feature/route-a-foundation.
const baselineSQLiteSchema = `CREATE TABLE IF NOT EXISTS mrsn_enrollment_requests (
		id TEXT PRIMARY KEY,
		status TEXT NOT NULL,
		payload_json TEXT NOT NULL,
		token_hash BLOB NOT NULL CHECK(length(token_hash)=32),
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL
	)`
const baselineSQLiteIndex = `CREATE INDEX IF NOT EXISTS idx_mrsn_enrollment_status_expiry ON mrsn_enrollment_requests(status, expires_at)`
const baselineSQLiteTime = "2006-01-02T15:04:05.999999999Z07:00"
const baselineSQLiteInsert = `INSERT INTO mrsn_enrollment_requests(id,status,payload_json,token_hash,expires_at,created_at) VALUES(?,?,?,?,?,?)`

// Current development snapshots were created with this DDL before versioning.
const developmentSQLiteSchema = `CREATE TABLE IF NOT EXISTS mrsn_enrollment_requests (
	id TEXT PRIMARY KEY NOT NULL,
	status TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	token_hash BLOB NOT NULL CHECK(length(token_hash)=32),
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	substrate_setup_key_id TEXT NOT NULL DEFAULT ''
)`
const legacyReconciliationFixture = Status("LEGACY_RECONCILIATION")

func execSQLiteFixture(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func seedBaselineSQLite(t *testing.T, db *sql.DB, id, status string, expiry time.Time, peer string) string {
	t.Helper()
	token := "legacy-token-" + id
	hash := sha256.Sum256([]byte(token))
	fingerprint := sha256.Sum256([]byte("baseline public key bytes"))
	created := expiry.Add(-time.Hour)
	payload := map[string]any{
		"id": id, "status": status, "created_at": created, "expires_at": expiry,
		"label": "legacy device", "region": "MAINLAND_CHINA", "os": "Ubuntu 24 LTS",
		"device_key_fingerprint": fmt.Sprintf("%x", fingerprint), "requested_roles": []string{"PEER"},
		"historical_metadata": map[string]any{"note": "preserve this field"},
	}
	if status == "APPROVED" || status == "CONSUMED" || status == "REVOKED" {
		payload["approved_at"] = created.Add(time.Minute)
		payload["approved_roles"] = []string{"PEER"}
	}
	if status == "CONSUMED" || peer != "" {
		payload["consumed_at"] = created.Add(2 * time.Minute)
		payload["device_id"], payload["substrate_peer_id"] = "legacy-device", peer
	}
	if status == "REVOKED" {
		payload["revoked_at"] = created.Add(3 * time.Minute)
	}
	if status == "REJECTED" {
		payload["rejected_at"] = created.Add(time.Minute)
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	execSQLiteFixture(t, db, baselineSQLiteInsert, id, status, string(data), hash[:], expiry.UTC().Format(baselineSQLiteTime), created.UTC().Format(baselineSQLiteTime))
	return token
}

func TestSQLiteStoreInitMigratesExactBaseline(t *testing.T) {
	path := sqlitePath(t)
	db := openSQLite(t, path)
	execSQLiteFixture(t, db, baselineSQLiteSchema)
	execSQLiteFixture(t, db, baselineSQLiteIndex)
	execSQLiteFixture(t, db, `PRAGMA user_version = 71`)
	execSQLiteFixture(t, db, `CREATE TABLE unrelated (id TEXT PRIMARY KEY)`)
	execSQLiteFixture(t, db, `INSERT INTO unrelated VALUES ('keep-me')`)
	base := time.Date(2026, 12, 3, 13, 0, 0, 0, time.UTC)
	rows := []struct {
		id, old, peer string
		offset        time.Duration
		want          Status
	}{
		{"pending", "PENDING", "", 0, StatusExpired},
		{"approved", "APPROVED", "", 500 * time.Millisecond, StatusExpired},
		{"consumed-no-peer", "CONSUMED", "", 250 * time.Millisecond, StatusExpired},
		{"consumed-peer", "CONSUMED", "legacy-peer", time.Nanosecond, legacyReconciliationFixture},
		{"rejected", "REJECTED", "", 0, StatusRejected},
		{"revoked", "REVOKED", "", 0, StatusRevoked},
		{"revoked-peer", "REVOKED", "legacy-peer-old", 0, legacyReconciliationFixture},
	}
	for _, row := range rows {
		seedBaselineSQLite(t, db, row.id, row.old, base.Add(row.offset), row.peer)
	}
	store, err := NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		got, err := store.Get(row.id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != row.want || got.ID != row.id || got.SubstratePeerID != row.peer || got.SubstrateSetupKeyID != "" || got.TokenHash != sha256.Sum256([]byte("legacy-token-"+row.id)) || got.Label != "legacy device" || got.DeviceKeyFingerprint == "" {
			t.Fatalf("%s: %+v", row.id, got)
		}
		if got.ActivatedAt != nil || got.SubstrateCleanedAt != nil || got.RevokedBy != "" {
			t.Fatalf("%s: migration invented activation, cleanup, or actor: %+v", row.id, got)
		}
		if row.peer != "" && (got.DeviceID != "legacy-device" || got.ConsumedAt == nil || got.ApprovedAt == nil || len(got.ApprovedRoles) != 1 || got.ApprovedRoles[0] != "PEER") {
			t.Fatalf("%s: historical references or approval lost: %+v", row.id, got)
		}
		if (got.RevokedAt != nil) != (row.old == "REVOKED") || (got.RejectedAt != nil) != (row.old == "REJECTED") {
			t.Fatalf("%s: historical terminal timestamps changed: %+v", row.id, got)
		}
		wantExpiry := base.Add(row.offset)
		var status Status
		var expires, created, storageClass string
		if err := db.QueryRow(`SELECT status, expires_at, created_at, typeof(token_hash) FROM mrsn_enrollment_requests WHERE id = ?`, row.id).Scan(&status, &expires, &created, &storageClass); err != nil {
			t.Fatal(err)
		}
		const fixed = "2006-01-02T15:04:05.000000000Z"
		if status != row.want || expires != wantExpiry.Format(fixed) || created != wantExpiry.Add(-time.Hour).Format(fixed) || storageClass != "blob" || !got.ExpiresAt.Equal(wantExpiry) || !got.CreatedAt.Equal(wantExpiry.Add(-time.Hour)) {
			t.Fatalf("%s: status = %s, times = %q / %q, hash type = %s", row.id, status, expires, created, storageClass)
		}
	}
	var chronological string
	const orderSQL = `SELECT group_concat(id, ',') FROM (SELECT id FROM mrsn_enrollment_requests WHERE status = 'EXPIRED' ORDER BY expires_at)`
	if err := db.QueryRow(orderSQL).Scan(&chronological); err != nil || chronological != "pending,consumed-no-peer,approved" {
		t.Fatalf("expiry order = %q, %v", chronological, err)
	}
	var note string
	if err := db.QueryRow(`SELECT json_extract(payload_json, '$.historical_metadata.note') FROM mrsn_enrollment_requests WHERE id = 'pending'`).Scan(&note); err != nil || note != "preserve this field" {
		t.Fatalf("legacy audit extension was lost: %q, %v", note, err)
	}
	var version int
	var unrelated string
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 71 {
		t.Fatalf("user_version = %d, %v", version, err)
	}
	if err := db.QueryRow(`SELECT id FROM unrelated`).Scan(&unrelated); err != nil || unrelated != "keep-me" {
		t.Fatalf("unrelated table = %q, %v", unrelated, err)
	}
	assertSQLiteInitIsNoOp(t, path, db)

	cleaner := &recordingCleaner{}
	s, err := NewService(store, WithCleaner(cleaner))
	if err != nil {
		t.Fatal(err)
	}
	now := base.Add(-time.Minute)
	if _, err := s.Consume("approved", "legacy-token-approved", nil, now); !errors.Is(err, ErrExpired) {
		t.Fatalf("redeeming migrated approval: %v", err)
	}
	for _, id := range []string{"consumed-peer", "revoked-peer"} {
		if _, err := s.SetSetupKey(id, "new-key"); !errors.Is(err, ErrConflict) {
			t.Errorf("binding a new key for %s: %v", id, err)
		}
		if _, err := s.MarkActive(id, "new-peer", now); !errors.Is(err, ErrConflict) {
			t.Errorf("activating a new peer for %s: %v", id, err)
		}
		if _, err := s.Revoke(id, owner, now); !errors.Is(err, ErrConflict) {
			t.Errorf("revoking unverified peer for %s: %v", id, err)
		}
		if _, err := s.Cleanup(id, now); !errors.Is(err, ErrConflict) {
			t.Errorf("cleaning unverified peer for %s: %v", id, err)
		}
	}
	if calls := cleaner.Calls(); len(calls) != 0 {
		t.Fatalf("legacy peer IDs reached the cleaner: %+v", calls)
	}
}

func TestSQLiteStoreInitMigratesDevelopmentSnapshots(t *testing.T) {
	for _, fromAlter := range []bool{false, true} {
		t.Run(fmt.Sprintf("baseline-with-added-column=%v", fromAlter), func(t *testing.T) {
			path := sqlitePath(t)
			db := openSQLite(t, path)
			if fromAlter {
				execSQLiteFixture(t, db, baselineSQLiteSchema)
				execSQLiteFixture(t, db, `ALTER TABLE mrsn_enrollment_requests ADD COLUMN substrate_setup_key_id TEXT NOT NULL DEFAULT ''`)
			} else {
				execSQLiteFixture(t, db, developmentSQLiteSchema)
			}
			execSQLiteFixture(t, db, baselineSQLiteIndex)
			seedBaselineSQLite(t, db, "legacy-revoked", "REVOKED", testNow().Add(time.Hour), "legacy-peer")
			seedBaselineSQLite(t, db, "legacy-consumed", "CONSUMED", testNow().Add(time.Hour), "other-legacy-peer")
			seedBaselineSQLite(t, db, "legacy-pending", "PENDING", testNow().Add(time.Hour), "")
			for _, tc := range []struct {
				id                 string
				status, want       Status
				key, peer          string
				observed, mismatch bool
			}{
				{id: "approved", status: StatusApproved, want: StatusApproved},
				{id: "invalid-fingerprint", status: StatusApproved, want: StatusExpired, mismatch: true},
				{id: "invalid-key", status: StatusPending, want: StatusExpired},
				{id: "oversized-key", status: StatusApproved, want: StatusExpired},
				{id: "null-key-byte", status: StatusApproved, want: StatusExpired},
				{id: "provisioning", status: StatusProvisioning, want: StatusProvisioning, key: "bound-key"},
				{id: "active", status: StatusActive, want: StatusActive, key: "bound-active-key", peer: "active-peer", observed: true},
				{id: "active-without-key", status: StatusActive, want: StatusActive, peer: "old-observed-peer", observed: true},
				{id: "active-without-observation", status: StatusActive, want: legacyReconciliationFixture, key: "other-key", peer: "unverified-peer"},
				{id: "revoked", status: StatusRevoked, want: StatusRevoked, key: "bound-revoked-key", peer: "revoked-peer", observed: true},
			} {
				r := testRequest(tc.id, tc.status)
				nullByteIndex := -1
				switch tc.id {
				case "invalid-key":
					r.DevicePublicKey = [32]byte{} // SHA-256 match alone must not qualify it
				case "null-key-byte":
					// Find an inert valid fixture key with a literal zero byte, so replacing
					// that byte by null would leave the decoded key and fingerprint intact.
					for i := range 256 {
						seed := sha256.Sum256([]byte(fmt.Sprintf("sqlite-key-fixture-%d", i)))
						copy(r.DevicePublicKey[:], ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
						if nullByteIndex = bytes.IndexByte(r.DevicePublicKey[:], 0); nullByteIndex >= 0 {
							break
						}
					}
					if nullByteIndex < 0 {
						t.Fatal("no inert fixture key with a zero byte")
					}
				}
				r.DeviceKeyFingerprint = fmt.Sprintf("%x", sha256.Sum256(r.DevicePublicKey[:]))
				if tc.mismatch {
					r.DeviceKeyFingerprint = "unrelated-fingerprint"
				}
				r.SubstrateSetupKeyID, r.SubstratePeerID = "stale-payload-key", tc.peer
				at := testNow().Add(time.Minute)
				if tc.observed {
					r.ActivatedAt = &at
				}
				if tc.status == StatusRevoked {
					r.RevokedAt, r.RevokedBy, r.SubstrateCleanedAt = &at, owner, &at
				}
				data, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				execSQLiteFixture(t, db, insertSQL, r.ID, string(r.Status), string(data), r.TokenHash[:], r.ExpiresAt.Format(storedTimeLayout), r.CreatedAt.Format(storedTimeLayout), tc.key)
				if tc.id == "oversized-key" {
					// Go's fixed-array JSON decoder discards extra elements. Only the exact
					// serialized device key is eligible to keep its legacy approval.
					execSQLiteFixture(t, db, `UPDATE mrsn_enrollment_requests SET payload_json = json_set(payload_json, '$.device_public_key[#]', 0) WHERE id = ?`, r.ID)
				}
				if nullByteIndex >= 0 {
					keyPath := fmt.Sprintf("$.device_public_key[%d]", nullByteIndex)
					execSQLiteFixture(t, db, `UPDATE mrsn_enrollment_requests SET payload_json = json_set(payload_json, ?, NULL) WHERE id = ?`, keyPath, r.ID)
				}
			}
			store, err := NewSQLiteStore(db)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Init(); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				id        string
				status    Status
				key, peer string
				observed  bool
			}{
				{"legacy-revoked", legacyReconciliationFixture, "", "legacy-peer", false},
				{"legacy-consumed", legacyReconciliationFixture, "", "other-legacy-peer", false},
				{"legacy-pending", StatusExpired, "", "", false},
				{"approved", StatusApproved, "", "", false},
				{"invalid-fingerprint", StatusExpired, "", "", false},
				{"invalid-key", StatusExpired, "", "", false},
				{"oversized-key", StatusExpired, "", "", false},
				{"null-key-byte", StatusExpired, "", "", false},
				{"provisioning", StatusProvisioning, "bound-key", "", false},
				{"active", StatusActive, "bound-active-key", "active-peer", true},
				{"active-without-key", StatusActive, "", "old-observed-peer", true},
				{"active-without-observation", legacyReconciliationFixture, "other-key", "unverified-peer", false},
				{"revoked", StatusRevoked, "bound-revoked-key", "revoked-peer", true},
			} {
				got, err := store.Get(tc.id)
				if err != nil || got.Status != tc.status || got.SubstrateSetupKeyID != tc.key || got.SubstratePeerID != tc.peer || (got.ActivatedAt != nil) != tc.observed {
					t.Fatalf("%s: %+v, %v", tc.id, got, err)
				}
				if tc.id == "revoked" && (got.RevokedBy != owner || got.RevokedAt == nil || got.SubstrateCleanedAt == nil) {
					t.Fatalf("terminal audit metadata was lost: %+v", got)
				}
			}
			cleaner := &recordingCleaner{}
			s, err := NewService(store, WithCleaner(cleaner))
			if err != nil {
				t.Fatal(err)
			}
			const quarantined = "active-without-observation"
			if _, err := s.SetSetupKey(quarantined, "other-key"); err == nil || errors.Is(err, ErrConflict) {
				t.Errorf("retrying the recorded historical key must require reconciliation without signaling deletion: %v", err)
			}
			if got, err := store.Get(quarantined); err != nil || got.SubstrateSetupKeyID != "other-key" || got.SubstratePeerID != "unverified-peer" {
				t.Fatalf("historical IDs changed after attempted binding: %+v, %v", got, err)
			}
			if calls := cleaner.Calls(); len(calls) != 0 {
				t.Fatalf("historical references reached the cleaner: %+v", calls)
			}
			token := "token-approved"
			got, err := s.Consume("approved", token, consumeSignature("approved", token), testNow())
			if err != nil || got.Status != StatusProvisioning {
				t.Fatalf("valid development approval could not be resumed: %+v, %v", got, err)
			}
			assertSQLiteInitIsNoOp(t, path, db)
		})
	}
}

func assertSQLiteInitIsNoOp(t *testing.T, path string, db *sql.DB) {
	t.Helper()
	var before, after, version int
	if err := db.QueryRow(`PRAGMA schema_version`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT version FROM mrsn_enrollment_schema_version`).Scan(&version); err != nil || version != 1 {
		t.Fatalf("enrollment schema version = %d, %v", version, err)
	}
	const dataSQL = `SELECT group_concat(quote(id) || quote(status) || quote(payload_json) || quote(token_hash) || quote(expires_at) || quote(created_at) || quote(substrate_setup_key_id), '|') FROM (SELECT * FROM mrsn_enrollment_requests ORDER BY id)`
	var dataBefore, dataAfter sql.NullString
	if err := db.QueryRow(dataSQL).Scan(&dataBefore); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewSQLiteStore(openSQLite(t, path))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := reopened.Init(); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.QueryRow(`PRAGMA schema_version`).Scan(&after); err != nil || after != before {
		t.Fatalf("repeated Init modified schema: before = %d, after = %d, %v", before, after, err)
	}
	if err := db.QueryRow(dataSQL).Scan(&dataAfter); err != nil || dataAfter != dataBefore {
		t.Fatalf("repeated Init modified rows: %v", err)
	}
}

func TestSQLiteStoreInitRollsBackInvalidLegacyData(t *testing.T) {
	for _, tc := range []struct {
		name, update string
	}{
		{"null-id", `id = NULL`},
		{"blob-id", `id = CAST(id AS BLOB)`},
		{"text-hash", `token_hash = '0123456789abcdef0123456789abcdef'`},
		{"invalid-expiry", `expires_at = '2026-99-03T13:00:00Z'`},
		{"invalid-creation", `created_at = 'not a timestamp'`},
		{"invalid-json", `payload_json = 'not JSON'`},
		{"duplicate-field", `payload_json = '{"status":"APPROVED",' || substr(payload_json, 2)`},
		{"case-variant-field", `payload_json = '{"Status":"APPROVED",' || substr(payload_json, 2)`},
		{"noncanonical-field", `payload_json = json_remove(json_set(payload_json, '$.Status', 'PENDING'), '$.status')`},
		{"mismatched-id", `payload_json = json_set(payload_json, '$.id', 'another-id')`},
		{"mismatched-status", `status = 'APPROVED'`},
		{"unknown-status", `status = 'UNRECOGNIZED', payload_json = json_set(payload_json, '$.status', 'UNRECOGNIZED')`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openSQLite(t, sqlitePath(t))
			execSQLiteFixture(t, db, baselineSQLiteSchema)
			execSQLiteFixture(t, db, baselineSQLiteIndex)
			seedBaselineSQLite(t, db, "valid", "PENDING", testNow(), "")
			seedBaselineSQLite(t, db, "invalid", "PENDING", testNow(), "")
			execSQLiteFixture(t, db, `UPDATE mrsn_enrollment_requests SET `+tc.update+` WHERE id = 'invalid'`)
			const snapshot = `SELECT group_concat(quote(id) || quote(status) || quote(payload_json) || quote(token_hash) || quote(expires_at) || quote(created_at), '|') FROM (SELECT * FROM mrsn_enrollment_requests ORDER BY rowid)`
			var before, after string
			if err := db.QueryRow(snapshot).Scan(&before); err != nil {
				t.Fatal(err)
			}
			store, err := NewSQLiteStore(db)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 { // the failed attempt is retryable without a partial version
				if err := store.Init(); err == nil {
					t.Fatal("invalid required data accepted by migration")
				}
			}
			if err := db.QueryRow(snapshot).Scan(&after); err != nil || after != before {
				t.Fatalf("legacy data changed after failed migration: %v", err)
			}
			var objects int
			if err := db.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE name LIKE '%mrsn_enrollment%'`).Scan(&objects); err != nil || objects != 3 {
				t.Fatalf("legacy schema or marker changed: %d SQLite objects, %v", objects, err)
			}
			execSQLiteFixture(t, db, `DELETE FROM mrsn_enrollment_requests WHERE rowid = 2`)
			if err := store.Init(); err != nil {
				t.Fatalf("retry after removing the invalid fixture: %v", err)
			}
			if got, err := store.Get("valid"); err != nil || got.Status != StatusExpired {
				t.Fatalf("valid row after retry: %+v, %v", got, err)
			}
		})
	}
}

func TestSQLiteStoreInitRefusesToDropUnknownSchemaObjects(t *testing.T) {
	for _, create := range []string{
		`ALTER TABLE mrsn_enrollment_requests ADD COLUMN additional_metadata TEXT`,
		`CREATE INDEX unrelated_enrollment_lookup ON mrsn_enrollment_requests (created_at)`,
		`CREATE TABLE unrelated_enrollment_fk (id TEXT REFERENCES mrsn_enrollment_requests(id) ON DELETE CASCADE)`,
	} {
		t.Run(create, func(t *testing.T) {
			db := openSQLite(t, sqlitePath(t))
			execSQLiteFixture(t, db, baselineSQLiteSchema)
			execSQLiteFixture(t, db, create)
			seedBaselineSQLite(t, db, "valid", "PENDING", testNow(), "")
			store, err := NewSQLiteStore(db)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Init(); err == nil {
				t.Fatal("expected an error rather than silently dropping unknown schema or data")
			}
			var status string
			if err := db.QueryRow(`SELECT status FROM mrsn_enrollment_requests WHERE id = 'valid'`).Scan(&status); err != nil || status != "PENDING" {
				t.Fatalf("legacy row changed: %q, %v", status, err)
			}
		})
	}
}

func TestSQLiteStoreInitRejectsUnknownVersion(t *testing.T) {
	store, db := newSQLiteStore(t)
	if err := store.Create(testRequest("r1", StatusPending)); err != nil {
		t.Fatal(err)
	}
	execSQLiteFixture(t, db, `UPDATE mrsn_enrollment_schema_version SET version = 99`)
	if err := store.Init(); err == nil {
		t.Fatal("a newer enrollment schema version must not be downgraded")
	}
	var version int
	if err := db.QueryRow(`SELECT version FROM mrsn_enrollment_schema_version`).Scan(&version); err != nil || version != 99 {
		t.Fatalf("schema version changed: %d, %v", version, err)
	}
	if got, err := store.Get("r1"); err != nil || got.Status != StatusPending {
		t.Fatalf("request changed: %+v, %v", got, err)
	}
}

func TestSQLiteStoreInitMaintainsVersionedExpiryIndex(t *testing.T) {
	store, db := newSQLiteStore(t)
	execSQLiteFixture(t, db, `DROP INDEX idx_mrsn_enrollment_status_expiry`)
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	var cols string
	if err := db.QueryRow(`SELECT group_concat(name) FROM pragma_index_info('idx_mrsn_enrollment_status_expiry')`).Scan(&cols); err != nil || cols != "status,expires_at" {
		t.Fatalf("restored expiry index columns = %q, %v", cols, err)
	}
	execSQLiteFixture(t, db, `DROP INDEX idx_mrsn_enrollment_status_expiry`)
	execSQLiteFixture(t, db, `CREATE INDEX idx_mrsn_enrollment_status_expiry ON mrsn_enrollment_requests(created_at)`)
	if err := store.Init(); err == nil {
		t.Fatal("expected Init to reject a conflicting expiry index")
	}
	if err := db.QueryRow(`SELECT group_concat(name) FROM pragma_index_info('idx_mrsn_enrollment_status_expiry')`).Scan(&cols); err != nil || cols != "created_at" {
		t.Fatalf("conflicting expiry index was changed: %q, %v", cols, err)
	}
}

func TestSQLiteStoreConcurrentInit(t *testing.T) {
	for _, schema := range []struct{ name, ddl string }{
		{"fresh", ""},
		{"legacy", baselineSQLiteSchema},
		{"development", developmentSQLiteSchema},
	} {
		t.Run(schema.name, func(t *testing.T) {
			path := sqlitePath(t)
			db := openSQLite(t, path)
			if schema.ddl != "" {
				execSQLiteFixture(t, db, schema.ddl)
				execSQLiteFixture(t, db, baselineSQLiteIndex)
				seedBaselineSQLite(t, db, "old-approval", "APPROVED", testNow(), "")
			}
			stores := openSQLiteRaceStores(t, path, 8)
			for i, err := range raceSQLiteCalls(len(stores), func(i int) error { return stores[i].Init() }) {
				if err != nil {
					t.Fatalf("initializer %d failed: %v", i, err)
				}
				if schema.ddl != "" {
					if got, err := stores[i].Get("old-approval"); err != nil || got.Status != StatusExpired {
						t.Fatalf("initializer %d observed %+v, %v", i, got, err)
					}
				}
			}
			assertSQLiteInitIsNoOp(t, path, db)
		})
	}
}

func TestSQLiteStoreRejectsInvalidStorageClassesAndWidths(t *testing.T) {
	_, db := newSQLiteStore(t)
	fixed := "2026-12-03T12:00:00.000000000Z"
	for _, tc := range []struct {
		name             string
		id, hash         any
		expires, created string
	}{
		{"null-id", nil, make([]byte, 32), fixed, fixed},
		{"blob-id", []byte("r1"), make([]byte, 32), fixed, fixed},
		{"short-hash", "r1", make([]byte, 31), fixed, fixed},
		{"text-hash", "r1", strings.Repeat("x", 32), fixed, fixed},
		{"variable-expiry", "r1", make([]byte, 32), "2026-12-03T12:00:00Z", fixed},
		{"invalid-date", "r1", make([]byte, 32), "2026-02-30T12:00:00.000000000Z", fixed},
		{"non-utc-creation", "r1", make([]byte, 32), fixed, "2026-12-03T13:00:00.000000000+01:00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := db.Exec(insertSQL, tc.id, "PENDING", "{}", tc.hash, tc.expires, tc.created, ""); err == nil {
				t.Fatal("invalid enrollment column accepted")
			}
		})
	}
}

func TestSQLiteStoreCreateGetRoundTrip(t *testing.T) {
	store, db := newSQLiteStore(t)
	want := testRequest("r1", StatusProvisioning)
	want.ConsumedAt, want.SubstratePeerID = new(time.Time), "c9f8v7q0"
	want.SubstrateSetupKeyID = "2531583362"
	*want.ConsumedAt = testNow()
	if err := store.Create(want); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get("r1")
	if err != nil {
		t.Fatal(err)
	}
	assertSameRequest(t, got, want)
	var size int
	if err = db.QueryRow(`SELECT length(token_hash) FROM mrsn_enrollment_requests WHERE id = ?`, "r1").Scan(&size); err != nil || size != 32 {
		t.Fatalf("token_hash length = %d, %v", size, err)
	}
	if _, err = store.Get("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestSQLiteStoreCreateDuplicateIDReturnsConflict(t *testing.T) {
	store, _ := newSQLiteStore(t)
	first := testRequest("r1", StatusPending)
	if err := store.Create(first); err != nil {
		t.Fatal(err)
	}
	second := first
	second.Label = "other"
	if err := store.Create(second); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
	got, err := store.Get("r1")
	if err != nil || got.Label != first.Label {
		t.Fatalf("duplicate create overwrote the row: %+v %v", got, err)
	}
}

func TestSQLiteStoreCreateOtherErrorsAreNotConflicts(t *testing.T) {
	store, err := NewSQLiteStore(openSQLite(t, sqlitePath(t)))
	if err != nil {
		t.Fatal(err)
	}
	// Without Init the table does not exist: an error that is not a primary-key race
	// must not be reported as ErrConflict.
	if err = store.Create(testRequest("r1", StatusPending)); err == nil || errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
}

func TestStoredTimeLayoutIsFixedWidth(t *testing.T) {
	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	times := []time.Time{
		time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.FixedZone("UTC+8", 8*3600)), // stored in UTC
		base,
		base.Add(250 * time.Millisecond),
		base.Add(500 * time.Millisecond),
		base.Add(time.Second),
	}
	texts := make([]string, len(times))
	for i, at := range times {
		texts[i] = formatStoredTime(at)
		back, err := time.Parse(storedTimeLayout, texts[i])
		if err != nil || !back.Equal(at) || len(texts[i]) != 30 {
			t.Errorf("%s -> %q: round trip %v, %v", at, texts[i], back, err)
		}
	}
	for i := 1; i < len(texts); i++ {
		if !(texts[i-1] < texts[i]) {
			t.Errorf("%q should sort before %q", texts[i-1], texts[i])
		}
	}
}

func TestSQLiteStoreTimestampsSortChronologically(t *testing.T) {
	store, db := newSQLiteStore(t)
	base := testNow()
	for i, offset := range []time.Duration{0, 500 * time.Millisecond, 250 * time.Millisecond, time.Second} {
		r := testRequest(fmt.Sprintf("r%d", i), StatusPending)
		r.ExpiresAt = base.Add(offset)
		if err := store.Create(r); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.Query(`SELECT id FROM mrsn_enrollment_requests ORDER BY expires_at`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var order []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		order = append(order, id)
	}
	if want := []string{"r0", "r2", "r1", "r3"}; strings.Join(order, ",") != strings.Join(want, ",") {
		t.Fatalf("ORDER BY expires_at = %v, want %v", order, want)
	}
	var text string
	if err = db.QueryRow(`SELECT expires_at FROM mrsn_enrollment_requests WHERE id = ?`, "r1").Scan(&text); err != nil || text != base.Add(500*time.Millisecond).Format(storedTimeLayout) {
		t.Fatalf("stored expires_at = %q, %v", text, err)
	}
}

func TestSQLiteStoreCompareAndSwap(t *testing.T) {
	store, db := newSQLiteStore(t)
	original := testRequest("r1", StatusPending)
	if err := store.Create(original); err != nil {
		t.Fatal(err)
	}
	next := original
	next.Status, next.ApprovedRoles = StatusApproved, []string{"PEER"}
	// token_hash and expires_at are written once: a caller that changes them must not
	// be able to rewrite the columns through the swap.
	next.TokenHash[0] ^= 0xff
	next.ExpiresAt = next.ExpiresAt.Add(time.Hour)
	next.CreatedAt = next.CreatedAt.Add(time.Hour)
	next.ID = "other"
	if err := store.CompareAndSwap("r1", StatusPending, next); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("got %v", err)
	}
	next.ID = "r1"
	if err := store.CompareAndSwap("r1", StatusPending, next); err != nil {
		t.Fatal(err)
	}
	var hash []byte
	var expires, created string
	if err := db.QueryRow(`SELECT token_hash, expires_at, created_at FROM mrsn_enrollment_requests WHERE id = ?`, "r1").Scan(&hash, &expires, &created); err != nil {
		t.Fatal(err)
	}
	if [32]byte(hash) != original.TokenHash || expires != formatStoredTime(original.ExpiresAt) || created != formatStoredTime(original.CreatedAt) {
		t.Fatalf("swap rewrote immutable columns: hash = %x, expires_at = %q, created_at = %q", hash, expires, created)
	}
	if got, err := store.Get("r1"); err != nil || got.Status != StatusApproved || got.TokenHash != original.TokenHash || !got.ExpiresAt.Equal(original.ExpiresAt) || !got.CreatedAt.Equal(original.CreatedAt) {
		t.Fatalf("%+v %v", got, err)
	}
	// The swap only succeeds from the status the caller expects.
	if err := store.CompareAndSwap("r1", StatusPending, next); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
	missing := next
	missing.ID = "missing"
	if err := store.CompareAndSwap("missing", StatusPending, missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestSQLiteStoreBindSetupKey(t *testing.T) {
	store, db := newSQLiteStore(t)
	if err := store.Create(testRequest("r1", StatusProvisioning)); err != nil {
		t.Fatal(err)
	}
	column := func(id string) string {
		t.Helper()
		var bound string
		if err := db.QueryRow(`SELECT substrate_setup_key_id FROM mrsn_enrollment_requests WHERE id = ?`, id).Scan(&bound); err != nil {
			t.Fatal(err)
		}
		return bound
	}
	if column("r1") != "" { // Create initialises the binding
		t.Fatalf("a new request is bound to %q", column("r1"))
	}
	for _, tc := range []struct {
		name      string
		got, want error
	}{
		{"unknown request", store.BindSetupKey("missing", StatusProvisioning, "k1"), ErrNotFound},
		{"empty key", store.BindSetupKey("r1", StatusProvisioning, ""), ErrInvalidInput},
		{"another status", store.BindSetupKey("r1", StatusActive, "k1"), ErrConflict},
	} {
		if !errors.Is(tc.got, tc.want) {
			t.Errorf("%s: got %v", tc.name, tc.got)
		}
	}
	if got, err := store.Get("r1"); err != nil || got.SubstrateSetupKeyID != "" {
		t.Fatalf("%+v %v", got, err)
	}
	if err := store.BindSetupKey("r1", StatusProvisioning, "k1"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Get("r1"); err != nil || got.SubstrateSetupKeyID != "k1" || column("r1") != "k1" {
		t.Fatalf("%+v %v, column = %q", got, err, column("r1"))
	}
	if err := store.BindSetupKey("r1", StatusProvisioning, "k1"); err != nil { // the same key again is a no-op
		t.Fatalf("got %v", err)
	}
	if err := store.BindSetupKey("r1", StatusProvisioning, "k2"); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
	// The swap cannot move the binding either.
	r, err := store.Get("r1")
	if err != nil {
		t.Fatal(err)
	}
	r.Status, r.SubstrateSetupKeyID = StatusActive, "moved"
	if err = store.CompareAndSwap("r1", StatusProvisioning, r); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Get("r1"); err != nil || got.Status != StatusActive || got.SubstrateSetupKeyID != "k1" || column("r1") != "k1" {
		t.Fatalf("%+v %v, column = %q", got, err, column("r1"))
	}

}

func TestSQLiteStoreConcurrentSetupKeyOnlyOneWins(t *testing.T) {
	for _, viaService := range []bool{false, true} {
		t.Run(fmt.Sprintf("via-service=%v", viaService), func(t *testing.T) {
			path := sqlitePath(t)
			db := openSQLite(t, path)
			store, err := NewSQLiteStore(db)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Init(); err != nil {
				t.Fatal(err)
			}
			r := testRequest("request", StatusProvisioning)
			if err := store.Create(r); err != nil {
				t.Fatal(err)
			}
			stores := openSQLiteRaceStores(t, path, 20)
			services := make([]*Service, len(stores))
			for i, competitor := range stores {
				services[i], err = NewService(competitor)
				if err != nil {
					t.Fatal(err)
				}
			}
			keyID := func(i int) string { return fmt.Sprintf("key-%d", i) }
			results := raceSQLiteCalls(len(stores), func(i int) error {
				if !viaService {
					return stores[i].BindSetupKey(r.ID, StatusProvisioning, keyID(i))
				}
				got, err := services[i].SetSetupKey(r.ID, keyID(i))
				if err == nil && (got.Status != StatusProvisioning || got.SubstrateSetupKeyID != keyID(i)) {
					return fmt.Errorf("SetSetupKey(%s) returned %+v", keyID(i), got)
				}
				return err
			})
			winner := -1
			for i, err := range results {
				switch {
				case err == nil && winner < 0:
					winner = i
				case err == nil:
					t.Fatalf("%s and %s both reported success", keyID(winner), keyID(i))
				case !errors.Is(err, ErrConflict):
					t.Errorf("%s: expected a clean ErrConflict, got %v", keyID(i), err)
				}
			}
			if winner < 0 {
				t.Fatal("no contender reported success")
			}
			var column string
			if err := db.QueryRow(`SELECT substrate_setup_key_id FROM mrsn_enrollment_requests WHERE id = ?`, r.ID).Scan(&column); err != nil || column != keyID(winner) {
				t.Fatalf("winner %s, persisted column %q, %v", keyID(winner), column, err)
			}
			got, err := store.Get(r.ID)
			if err != nil || got.Status != StatusProvisioning || got.SubstrateSetupKeyID != keyID(winner) {
				t.Fatalf("winner %s, persisted request %+v, %v", keyID(winner), got, err)
			}
		})
	}
}

func TestSQLiteStoreRejectsCorruptRows(t *testing.T) {
	store, db := newSQLiteStore(t)
	if err := store.Create(testRequest("r1", StatusPending)); err != nil {
		t.Fatal(err)
	}
	// Deliberately bypass CHECK constraints so this test still exercises Get's defense
	// in depth, rather than relying on the schema to reject an injected corrupt row.
	db.SetMaxOpenConns(1)
	execSQLiteFixture(t, db, `PRAGMA ignore_check_constraints = ON`)
	for _, tc := range []struct{ set, want string }{
		{`payload_json = 'not json'`, "decode enrollment request"},
		{`payload_json = '{"id":"other"}'`, "does not belong to id"},
		{`payload_json = '{"id":"r1","status":"APPROVED"}'`, "stored enrollment status"},
		{`payload_json = '{"id":"r1","status":"PENDING"}', token_hash = '0123456789abcdef0123456789abcdef'`, "32-byte BLOB"},
		{`token_hash = zeroblob(32), expires_at = 'yesterday'`, "stored enrollment expiry"},
		{`expires_at = '2026-12-03T13:00:00.000000000Z', created_at = 'not a timestamp'`, "stored enrollment creation"},
	} {
		if _, err := db.Exec(`UPDATE mrsn_enrollment_requests SET ` + tc.set + ` WHERE id = 'r1'`); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Get("r1"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("after setting %s: got %v", tc.set, err)
		}
	}
}

func TestSQLiteStoreReportsDriverErrors(t *testing.T) {
	store, db := newSQLiteStore(t)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	r := testRequest("r1", StatusPending)
	for name, call := range map[string]func() error{
		"Init":           store.Init,
		"Create":         func() error { return store.Create(r) },
		"Get":            func() error { _, err := store.Get("r1"); return err },
		"CompareAndSwap": func() error { return store.CompareAndSwap("r1", StatusPending, r) },
		"BindSetupKey":   func() error { return store.BindSetupKey("r1", StatusProvisioning, "k1") },
	} {
		if err := call(); err == nil || errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound) {
			t.Errorf("%s on a closed database: got %v", name, err)
		}
	}
}

func TestSQLiteStoreConcurrentConsumeOnlyOneWins(t *testing.T) {
	store, _ := newSQLiteStore(t)
	s, _ := NewService(store)
	ticket, now := issueAndApprove(t, s)
	sig := consumeSignature(ticket.Request.ID, ticket.Token)
	wins := 0
	for i, err := range raceSQLiteCalls(20, func(int) error {
		_, err := s.Consume(ticket.Request.ID, ticket.Token, sig, now)
		return err
	}) {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrConflict) {
			t.Errorf("contender %d: expected ErrConflict, got %v", i, err)
		}
	}
	if wins != 1 {
		t.Fatalf("expected one winner, got %d", wins)
	}
	got, err := store.Get(ticket.Request.ID)
	if err != nil || got.Status != StatusProvisioning || got.ConsumedAt == nil || !got.ConsumedAt.Equal(now) {
		t.Fatalf("%+v %v", got, err)
	}
}

// Without a busy timeout a held writer lock can prevent all contenders from
// redeeming the token. They get a database error, not a false ErrConflict.
func TestSQLiteStoreConcurrentConsumeHoldsUnderLockContention(t *testing.T) {
	path := sqlitePath(t)
	lockDB := openSQLite(t, path)       // enable WAL so every contender can read
	db, err := sql.Open("sqlite", path) // driver defaults: no busy timeout
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store, err := NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Init(); err != nil {
		t.Fatal(err)
	}
	s, _ := NewService(store)
	ticket, now := issueAndApprove(t, s)
	sig := consumeSignature(ticket.Request.ID, ticket.Token)
	ctx := context.Background()
	lock, err := lockDB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := lock.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = lock.ExecContext(ctx, `ROLLBACK`) }()

	for i, err := range raceSQLiteCalls(20, func(int) error {
		_, err := s.Consume(ticket.Request.ID, ticket.Token, sig, now)
		return err
	}) {
		if err == nil || errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "SQLITE_BUSY") {
			t.Errorf("contender %d: expected a database lock error, got %v", i, err)
		}
	}
	if got, err := store.Get(ticket.Request.ID); err != nil || got.Status != StatusApproved || got.ConsumedAt != nil {
		t.Fatalf("failed contenders changed the request: %+v, %v", got, err)
	}
	if _, err := lock.ExecContext(ctx, `ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Consume(ticket.Request.ID, ticket.Token, sig, now); err != nil || got.Status != StatusProvisioning {
		t.Fatalf("retry after releasing the lock: %+v, %v", got, err)
	}
}

func TestSQLiteStorePersistsAcrossReopen(t *testing.T) {
	cleaner := &recordingCleaner{}
	path := sqlitePath(t)
	store, err := NewSQLiteStore(openSQLite(t, path))
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Init(); err != nil {
		t.Fatal(err)
	}
	s, _ := NewService(store, WithCleaner(cleaner))
	now := testNow()
	ticket, err := s.Issue(testInput(), now)
	if err != nil {
		t.Fatal(err)
	}
	id := ticket.Request.ID
	approved, err := s.Approve(id, ticket.Request.DeviceKeyFingerprint, owner, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.db.Close(); err != nil { // restart
		t.Fatal(err)
	}

	reopened, err := NewSQLiteStore(openSQLite(t, path))
	if err != nil {
		t.Fatal(err)
	}
	if err = reopened.Init(); err != nil {
		t.Fatal(err)
	}
	s, _ = NewService(reopened, WithCleaner(cleaner))
	got, err := reopened.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	assertSameRequest(t, got, approved)
	// The lifecycle continues on the persisted token hash and device public key.
	later := now.Add(time.Minute)
	if got, err = s.Consume(id, ticket.Token, consumeSignature(id, ticket.Token), later); err != nil || got.Status != StatusProvisioning {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err = s.SetSetupKey(id, "2531583362"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.MarkActive(id, "c9f8v7q0", later); err != nil {
		t.Fatal(err)
	}
	final, err := s.Revoke(id, owner, later)
	if err != nil {
		t.Fatal(err)
	}
	if final.Status != StatusRevoked || final.ApprovedBy != owner || final.RevokedBy != owner || final.SubstrateSetupKeyID != "2531583362" || final.SubstratePeerID != "c9f8v7q0" {
		t.Fatalf("%+v", final)
	}
	if final.SubstrateCleanedAt == nil || !final.SubstrateCleanedAt.Equal(later) {
		t.Fatalf("%+v", final)
	}
	if calls := cleaner.Calls(); len(calls) != 1 || calls[0].SubstrateSetupKeyID != "2531583362" || calls[0].SubstratePeerID != "c9f8v7q0" {
		t.Fatalf("cleanup calls = %+v", calls)
	}
	if got, err = reopened.Get(id); err != nil {
		t.Fatal(err)
	}
	assertSameRequest(t, got, final)
}
