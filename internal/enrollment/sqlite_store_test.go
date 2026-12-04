package enrollment

import (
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

// A table created before the setup-key binding existed is upgraded by Init.
func TestSQLiteStoreInitAddsSetupKeyColumnToOlderTables(t *testing.T) {
	db := openSQLite(t, sqlitePath(t))
	const olderSchema = `CREATE TABLE mrsn_enrollment_requests (
	id TEXT PRIMARY KEY NOT NULL,
	status TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	token_hash BLOB NOT NULL CHECK(length(token_hash)=32),
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL
)`
	if _, err := db.Exec(olderSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO mrsn_enrollment_requests(id,status,payload_json,token_hash,expires_at,created_at) VALUES(?,?,?,?,?,?)`, "r1", "PROVISIONING", `{"id":"r1","status":"PROVISIONING"}`, make([]byte, 32), "2026-12-03T13:00:00.000000000Z", "2026-12-03T12:00:00.000000000Z"); err != nil {
		t.Fatal(err)
	}
	store, err := NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // upgrades once, and is safe to repeat
		if err = store.Init(); err != nil {
			t.Fatal(err)
		}
	}
	var notnull int
	var dflt sql.NullString
	if err = db.QueryRow(`SELECT "notnull", dflt_value FROM pragma_table_info('mrsn_enrollment_requests') WHERE name = 'substrate_setup_key_id'`).Scan(&notnull, &dflt); err != nil || notnull != 1 || !dflt.Valid || dflt.String != "''" {
		t.Fatalf("substrate_setup_key_id column: notnull = %d, default = %+v, %v", notnull, dflt, err)
	}
	// The older row reads as unbound and takes a binding.
	if got, err := store.Get("r1"); err != nil || got.SubstrateSetupKeyID != "" {
		t.Fatalf("%+v %v", got, err)
	}
	if err = store.BindSetupKey("r1", StatusProvisioning, "k1"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Get("r1"); err != nil || got.SubstrateSetupKeyID != "k1" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestSQLiteStoreRejectsNullIDAndMalformedHash(t *testing.T) {
	_, db := newSQLiteStore(t)
	if _, err := db.Exec(insertSQL, nil, "PENDING", "{}", make([]byte, 32), "x", "y", ""); err == nil || !strings.Contains(err.Error(), "NOT NULL") {
		t.Fatalf("NULL id: got %v", err)
	}
	if _, err := db.Exec(insertSQL, "r1", "PENDING", "{}", make([]byte, 31), "x", "y", ""); err == nil {
		t.Fatal("31-byte token hash accepted")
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
	next.ID = "other"
	if err := store.CompareAndSwap("r1", StatusPending, next); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("got %v", err)
	}
	next.ID = "r1"
	if err := store.CompareAndSwap("r1", StatusPending, next); err != nil {
		t.Fatal(err)
	}
	var hash []byte
	var expires string
	if err := db.QueryRow(`SELECT token_hash, expires_at FROM mrsn_enrollment_requests WHERE id = ?`, "r1").Scan(&hash, &expires); err != nil {
		t.Fatal(err)
	}
	if [32]byte(hash) != original.TokenHash || expires != formatStoredTime(original.ExpiresAt) {
		t.Fatalf("swap rewrote immutable columns: hash = %x, expires_at = %q", hash, expires)
	}
	if got, err := store.Get("r1"); err != nil || got.Status != StatusApproved || got.TokenHash != original.TokenHash || !got.ExpiresAt.Equal(original.ExpiresAt) {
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

	if err = store.Create(testRequest("r2", StatusProvisioning)); err != nil {
		t.Fatal(err)
	}
	bind := func(keyID string) error { return store.BindSetupKey("r2", StatusProvisioning, keyID) }
	stored := func() string { return column("r2") }
	wins, conflicts, key, other := raceSetupKeys(bind, stored)
	assertOneKeyWins(t, wins, conflicts, key, other)
}

func TestSQLiteStoreConcurrentSetSetupKeyOnlyOneWins(t *testing.T) {
	store, _ := newSQLiteStore(t)
	s, _ := NewService(store)
	ticket, _ := provisioning(t, s)
	stored := func() string {
		r, err := store.Get(ticket.Request.ID)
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

func TestSQLiteStoreRejectsCorruptRows(t *testing.T) {
	store, db := newSQLiteStore(t)
	if err := store.Create(testRequest("r1", StatusPending)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ set, want string }{
		{`payload_json = 'not json'`, "decode enrollment request"},
		{`payload_json = '{"id":"other"}'`, "does not belong to id"},
		{`payload_json = '{"id":"r1"}', expires_at = 'yesterday'`, "stored enrollment expiry"},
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
	var wg sync.WaitGroup
	var mu sync.Mutex
	var wins, conflicts int
	var other []error
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Consume(ticket.Request.ID, ticket.Token, sig, now)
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
	wg.Wait()
	if wins != 1 || conflicts != 19 {
		t.Fatalf("wins = %d, conflicts = %d, other errors = %v", wins, conflicts, other)
	}
	got, err := store.Get(ticket.Request.ID)
	if err != nil || got.Status != StatusProvisioning || got.ConsumedAt == nil || !got.ConsumedAt.Equal(now) {
		t.Fatalf("%+v %v", got, err)
	}
}

// Without a busy timeout the driver reports SQLITE_BUSY for the losers instead of a
// clean ErrConflict, and a contended race can fail for everyone. The single conditional
// UPDATE still never admits more than one winner.
func TestSQLiteStoreConcurrentConsumeHoldsUnderLockContention(t *testing.T) {
	db, err := sql.Open("sqlite", sqlitePath(t)) // driver defaults: no busy timeout
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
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
	var wg sync.WaitGroup
	var mu sync.Mutex
	var wins int
	var unexplained []error
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Consume(ticket.Request.ID, ticket.Token, sig, now)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, ErrConflict), strings.Contains(err.Error(), "database is locked"):
			default:
				unexplained = append(unexplained, err)
			}
		}()
	}
	wg.Wait()
	if wins > 1 || len(unexplained) > 0 {
		t.Fatalf("wins = %d, unexplained errors = %v", wins, unexplained)
	}
	// With no winner the request is still APPROVED, so any of the callers can retry.
	want := StatusApproved
	if wins == 1 {
		want = StatusProvisioning
	}
	if got, err := store.Get(ticket.Request.ID); err != nil || got.Status != want {
		t.Fatalf("wins = %d, stored = %+v, %v", wins, got, err)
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
