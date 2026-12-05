package enrollment

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A command that only inspects the store must leave the store as it found it. These are the
// three reads it needs: an opener that does not create the file or change its journal mode, the
// schema version without an upgrade, and the version a reader expects.

func fileDigest(t *testing.T, path string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}

func journalMode(t *testing.T, db *sql.DB) string {
	t.Helper()
	var mode string
	if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	return strings.ToLower(mode)
}

// aRollbackJournalDatabase is a database another tool left in the rollback journal mode, with
// one table the enrollment store does not know.
func aRollbackJournalDatabase(t *testing.T) string {
	t.Helper()
	path := sqlitePath(t)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE other (id TEXT PRIMARY KEY NOT NULL); INSERT INTO other VALUES ('kept')`); err != nil {
		t.Fatal(err)
	}
	if got := journalMode(t, db); got != "delete" {
		t.Fatalf("the fixture must start in the rollback journal mode, got %q", got)
	}
	return path
}

func TestOpenSQLiteReadOnlyRefusesToCreateTheDatabase(t *testing.T) {
	path := sqlitePath(t)
	db, err := OpenSQLiteReadOnly(path)
	if err == nil || db != nil {
		db.Close()
		t.Fatal("a path without a database must be an error, not a new empty database")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the database must not be created: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(path) + "-wal"); !errors.Is(err, os.ErrNotExist) {
		t.Error("nothing may be created next to it either")
	}
	for _, blank := range []string{"", "  "} {
		if db, err := OpenSQLiteReadOnly(blank); err == nil || db != nil || !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%q: want ErrInvalidInput, got %v", blank, err)
		}
	}
	// A directory is not a database.
	dir := t.TempDir()
	if db, err := OpenSQLiteReadOnly(dir); err == nil || db != nil {
		db.Close()
		t.Error("a directory must be refused")
	}
}

// The read-only opener leaves the journal mode alone. The opener of the service switches it to
// WAL, which is right for the service and is a change to the file.
func TestOpenSQLiteReadOnlyChangesNothingInTheFile(t *testing.T) {
	path := aRollbackJournalDatabase(t)
	before := fileDigest(t, path)
	db, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got := journalMode(t, db); got != "delete" {
		t.Errorf("the journal mode must stay as it was, got %q", got)
	}
	var kept string
	if err := db.QueryRow(`SELECT id FROM other`).Scan(&kept); err != nil || kept != "kept" {
		t.Errorf("the database must be readable: %q, %v", kept, err)
	}
	if _, err := db.Exec(`INSERT INTO other VALUES ('not written')`); err == nil {
		t.Error("a write through the read-only connection must fail")
	}
	db.Close()
	if after := fileDigest(t, path); after != before {
		t.Error("the file changed")
	}

	service, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if got := journalMode(t, service); got != "wal" {
		t.Errorf("the service's opener sets WAL, as documented: got %q", got)
	}
}

// Through the read-only connection a store reads what the service wrote, and nothing it does
// can change the store: a swap, a bind and a create all fail. SQLite lets a transaction that
// writes nothing begin on a read-only connection, so Init on a database that is already at the
// current version is a no-op there; it fails only when it has something to write, which is the
// next test.
func TestAStoreOnTheReadOnlyConnectionReadsAndCannotWrite(t *testing.T) {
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
	if err := writer.Create(testRequest("r1", StatusActive)); err != nil {
		t.Fatal(err)
	}
	service.Close()

	before := fileDigest(t, path)
	db, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reader, err := NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.List()
	if err != nil || len(got) != 1 || got[0].ID != "r1" {
		t.Fatalf("the reader must read the request the service wrote: %+v, %v", got, err)
	}
	if err := reader.Init(); err != nil {
		t.Errorf("on a database at the current version Init has nothing to write: %v", err)
	}
	next := got[0]
	next.Status = StatusRevoked
	if err := reader.CompareAndSwap("r1", StatusActive, next); err == nil {
		t.Error("a swap must fail on a read-only connection")
	}
	if err := reader.BindSetupKey("r1", StatusActive, "key-1"); err == nil {
		t.Error("a bind must fail on a read-only connection")
	}
	if err := reader.Create(testRequest("r2", StatusPending)); err == nil {
		t.Error("a create must fail on a read-only connection")
	}
	again, err := reader.List()
	if err != nil || len(again) != 1 || again[0].Status != StatusActive {
		t.Errorf("the store must be as it was: %+v, %v", again, err)
	}
	db.Close()
	if after := fileDigest(t, path); after != before {
		t.Error("the file changed")
	}
}

// A database that needs the schema cannot get it through the read-only connection: Init fails
// at its first write, and leaves the file as it found it.
func TestInitCannotUpgradeThroughTheReadOnlyConnection(t *testing.T) {
	path := sqlitePath(t)
	service, err := OpenSQLite(path) // an empty database, which the service never initialized
	if err != nil {
		t.Fatal(err)
	}
	service.Close()
	before := fileDigest(t, path)

	db, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reader, err := NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Init(); err == nil || !strings.Contains(err.Error(), "readonly") {
		t.Errorf("Init must fail on a read-only connection: %v", err)
	}
	if version, err := SchemaVersion(db); err != nil || version != 0 {
		t.Errorf("the database must still be without a schema: version %d, %v", version, err)
	}
	if _, err := reader.List(); err == nil {
		t.Error("there is no request table to list")
	}
	db.Close()
	if after := fileDigest(t, path); after != before {
		t.Error("the file changed")
	}
}

func TestSchemaVersionIsReadWithoutAnUpgrade(t *testing.T) {
	// A database the service never initialized: no version table, version 0. After Init it is
	// at the version a reader expects.
	path := sqlitePath(t)
	fresh, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	version, err := SchemaVersion(fresh)
	if err != nil || version != 0 {
		t.Fatalf("before Init: want version 0, got %d, %v", version, err)
	}
	store, err := NewSQLiteStore(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	if version, err := SchemaVersion(fresh); err != nil || version != CurrentSchemaVersion {
		t.Fatalf("after Init: want version %d, got %d, %v", CurrentSchemaVersion, version, err)
	}
	if err := fresh.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := SchemaVersion(fresh); err == nil {
		t.Error("a closed database must be an error")
	}
	if _, err := SchemaVersion(nil); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("without a connection: want ErrInvalidInput, got %v", err)
	}

	// Through the read-only connection: the same version, and nothing upgraded. The file is as
	// the service left it.
	before := fileDigest(t, path)
	db, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	if version, err := SchemaVersion(db); err != nil || version != CurrentSchemaVersion {
		t.Fatalf("through the read-only connection: want version %d, got %d, %v", CurrentSchemaVersion, version, err)
	}
	db.Close()
	if after := fileDigest(t, path); after != before {
		t.Error("reading the version changed the file")
	}

	// A database without an enrollment schema has version 0, whichever connection reads it.
	other, err := OpenSQLiteReadOnly(aRollbackJournalDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if version, err := SchemaVersion(other); err != nil || version != 0 {
		t.Fatalf("a database without an enrollment schema: want version 0, got %d, %v", version, err)
	}
}

// The version is read as Init reads it: a marker table that is not the one the store writes, or
// more than one row in it, is an error and not a version.
func TestSchemaVersionRefusesWhatInitRefuses(t *testing.T) {
	cases := map[string]struct {
		ddl  string
		want string
	}{
		"another table of that name": {
			`CREATE TABLE mrsn_enrollment_schema_version (version INTEGER PRIMARY KEY NOT NULL, note TEXT NOT NULL)`,
			"unrecognized enrollment schema version table"},
		"two rows": {
			`CREATE TABLE mrsn_enrollment_schema_version (version INTEGER PRIMARY KEY NOT NULL); INSERT INTO mrsn_enrollment_schema_version VALUES (1), (2)`,
			"expected one enrollment schema version row, found 2"},
		"no row": {
			`CREATE TABLE mrsn_enrollment_schema_version (version INTEGER PRIMARY KEY NOT NULL)`,
			"expected one enrollment schema version row, found 0"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := sqlitePath(t)
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := raw.Exec(tc.ddl); err != nil {
				t.Fatal(err)
			}
			raw.Close()
			db, err := OpenSQLiteReadOnly(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			version, err := SchemaVersion(db)
			if err == nil || version != 0 || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want an error saying %q, got version %d, %v", tc.want, version, err)
			}
		})
	}
}
