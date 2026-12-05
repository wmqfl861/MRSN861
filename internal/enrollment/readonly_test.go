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

// A command that only inspects the store must leave the store as it found it: an opener that
// does not create the file or change its journal mode, and a read that takes the store as the
// service leaves it.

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

// directory lists what is in the directory of the database, so that a test can tell that
// nothing was created next to it.
func directory(t *testing.T, path string) string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return strings.Join(names, " ")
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
	empty := directory(t, path) // the directory of the database does not exist yet
	db, err := OpenSQLiteReadOnly(path)
	if err == nil || db != nil {
		db.Close()
		t.Fatal("a path without a database must be an error, not a new empty database")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the database must not be created: %v", err)
	}
	// Nothing may be created next to it either: not the database, not the write-ahead log, not
	// its index. Those sit beside the database file, named after it.
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s must not be created: %v", suffix, err)
		}
	}
	if got := directory(t, path); got != empty {
		t.Errorf("the directory changed: %q, was %q", got, empty)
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
	before, beforeAt := fileDigest(t, path), fileModTime(t, path)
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
	if after, afterAt := fileDigest(t, path), fileModTime(t, path); after != before || !afterAt.Equal(beforeAt) {
		t.Error("the file changed")
	}
	if side := sideFiles(t, path); side != "none" {
		t.Errorf("a database in the rollback journal mode needs no side file: %s", side)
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

// Through the read-only connection a store reads the rows put into its table, and nothing it
// does can change the store: a swap, a bind and a create all fail.
//
// SQLite lets a transaction that writes nothing begin on a read-only connection. So Init through
// that connection does nothing and succeeds on a database that is already at the current
// version, with its index in place, because it has nothing to write; it fails at its first
// write on any other database, which is the next test.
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

	before, beforeAt := fileDigest(t, path), fileModTime(t, path)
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
		t.Fatalf("the reader must read the request put into the table: %+v, %v", got, err)
	}
	if current, err := ReadCurrent(db); err != nil || len(current) != 1 || current[0].ID != "r1" {
		t.Errorf("ReadCurrent must read it too: %+v, %v", current, err)
	}
	if err := reader.Init(); err != nil {
		t.Errorf("on a database at the current version, with its index, Init has nothing to write: %v", err)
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
	if after, afterAt := fileDigest(t, path), fileModTime(t, path); after != before || !afterAt.Equal(beforeAt) {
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
	before, beforeAt := fileDigest(t, path), fileModTime(t, path)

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
	if requests, err := ReadCurrent(db); err == nil || requests != nil || !strings.Contains(err.Error(), "no enrollment schema") {
		t.Errorf("the database must still be without a schema: %+v, %v", requests, err)
	}
	if _, err := reader.List(); err == nil {
		t.Error("there is no request table to list")
	}
	db.Close()
	if after, afterAt := fileDigest(t, path), fileModTime(t, path); after != before || !afterAt.Equal(beforeAt) {
		t.Error("the file changed")
	}
}

// What opening a database to read touches was said for one situation, and holds there: the
// service closed cleanly, and nothing was left beside the database.
//
// It does not describe a database the service is writing to. A database in the write-ahead log
// mode keeps what was committed since the last checkpoint in the log, and the database file
// behind still holds the earlier state. A copy of that file alone is not a copy of the store.
// It passes every check of the schema, and answers with a state the store no longer has. This
// is why a copy to read, where nothing may be written beside the database, is taken with
// SQLite's own backup, which reads the log with the file; and why the file alone is the store
// only once the last connection has closed the database cleanly.
func TestACopyOfTheDatabaseFileAloneIsNotTheStore(t *testing.T) {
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
	if err := writer.Create(testRequest("r1", StatusActive)); err != nil {
		t.Fatal(err)
	}
	// A checkpoint carries what was committed into the database file. The file is now the store.
	if _, err := service.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	// The service commits a revocation. It is in the log; the file still says ACTIVE.
	current, err := writer.Get("r1")
	if err != nil {
		t.Fatal(err)
	}
	current.Status = StatusRevoked
	if err := writer.CompareAndSwap("r1", StatusActive, current); err != nil {
		t.Fatal(err)
	}

	// The file, copied as an operator copies it who stops nothing.
	fileAlone := filepath.Join(t.TempDir(), "enrollment.db")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileAlone, b, 0o600); err != nil {
		t.Fatal(err)
	}
	status := func(path string) Status {
		t.Helper()
		requests, err := readThroughReadOnly(t, path)
		if err != nil || len(requests) != 1 {
			t.Fatalf("%s: read %+v, %v", path, requests, err)
		}
		return requests[0].Status
	}
	if got := status(path); got != StatusRevoked {
		t.Fatalf("the store revoked the request, and reads %s", got)
	}
	if got := status(fileAlone); got != StatusActive {
		t.Fatalf("the copy of the file alone reads %s; the hazard this test documents is gone, and the documents with it", got)
	}

	// SQLite's own copy reads the log with the file.
	backup := filepath.Join(t.TempDir(), "enrollment.db")
	if _, err := service.Exec(`VACUUM INTO ?`, backup); err != nil {
		t.Fatalf("VACUUM INTO, the way SQLite copies a database: %v", err)
	}
	if got := status(backup); got != StatusRevoked {
		t.Errorf("the backup reads %s, want the state of the store", got)
	}

	// Once the last connection has closed the database cleanly, the file alone is the store.
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	closed := filepath.Join(t.TempDir(), "enrollment.db")
	if b, err = os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(closed, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := status(closed); got != StatusRevoked {
		t.Errorf("a copy of the file after the last connection closed the database reads %s, want the state of the store", got)
	}
}

// A database the service never initialized is not read. After Init it is, through the service's
// own connection and through the read-only one alike, and reading it changes nothing.
func TestReadCurrentNeedsTheServiceToHaveInitialized(t *testing.T) {
	path := sqlitePath(t)
	fresh, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	if requests, err := ReadCurrent(fresh); err == nil || requests != nil || !strings.Contains(err.Error(), "no enrollment schema") {
		t.Fatalf("before Init: want a refusal, got %+v, %v", requests, err)
	}
	store, err := NewSQLiteStore(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	if requests, err := ReadCurrent(fresh); err != nil || len(requests) != 0 {
		t.Fatalf("after Init: want no request and no error, got %+v, %v", requests, err)
	}
	if err := fresh.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCurrent(fresh); err == nil {
		t.Error("a closed database must be an error")
	}

	before, beforeAt := fileDigest(t, path), fileModTime(t, path)
	db, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if requests, err := ReadCurrent(db); err != nil || len(requests) != 0 {
		t.Fatalf("through the read-only connection: want no request and no error, got %+v, %v", requests, err)
	}
	db.Close()
	if after, afterAt := fileDigest(t, path), fileModTime(t, path); after != before || !afterAt.Equal(beforeAt) {
		t.Error("reading changed the file")
	}

	// A database that is no enrollment database at all.
	other, err := OpenSQLiteReadOnly(aRollbackJournalDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if requests, err := ReadCurrent(other); err == nil || requests != nil || !strings.Contains(err.Error(), "no enrollment schema") {
		t.Errorf("a database without an enrollment schema: want a refusal, got %+v, %v", requests, err)
	}
}

// Opening a WAL database to read it does not change the database file: not its bytes, not its
// modification time, not its journal mode. It is still a WAL database being opened, so SQLite
// creates the two side files that any reader of a WAL database uses, the write-ahead log and its
// index, next to it. This is what the read-only guarantee means, and no more: the file is left
// alone, its directory may gain the two side files.
//
// This is a database the service closed cleanly, which left nothing beside it, and one reader.
// The log stays empty because nobody writes: a database the service is writing to keeps what was
// committed in its log, and the reader reads through it. That case is the next test.
func TestWhatOpeningToReadTouches(t *testing.T) {
	for _, mode := range []string{"wal", "delete"} {
		t.Run(mode, func(t *testing.T) {
			path := sqlitePath(t)
			service, err := OpenSQLite(path)
			if err != nil {
				t.Fatal(err)
			}
			store, err := NewSQLiteStore(service)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Init(); err != nil {
				t.Fatal(err)
			}
			if err := store.Create(testRequest("r1", StatusPending)); err != nil {
				t.Fatal(err)
			}
			if _, err := service.Exec(`PRAGMA journal_mode=` + mode); err != nil {
				t.Fatal(err)
			}
			service.Close()
			before, beforeAt := fileDigest(t, path), fileModTime(t, path)
			if side := sideFiles(t, path); side != "none" {
				t.Fatalf("the service closed cleanly, so nothing is left beside the database: %q", side)
			}

			db, err := OpenSQLiteReadOnly(path)
			if err != nil {
				t.Fatal(err)
			}
			reader, err := NewSQLiteStore(db)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := reader.List(); err != nil {
				t.Fatal(err)
			}
			if got := journalMode(t, db); got != mode {
				t.Errorf("the journal mode must stay %s: got %q", mode, got)
			}
			open := sideFiles(t, path)
			db.Close()
			afterwards := sideFiles(t, path)

			if after, afterAt := fileDigest(t, path), fileModTime(t, path); after != before || !afterAt.Equal(beforeAt) {
				t.Error("the database file changed")
			}
			side, logSize := "none", int64(0)
			if mode == "wal" {
				side = "-wal -shm"
			}
			if open != side || afterwards != side {
				t.Errorf("journal mode %s: side files while open to read %q, after closing %q, want %q", mode, open, afterwards, side)
			}
			if mode == "wal" {
				info, err := os.Stat(path + "-wal")
				if err != nil {
					t.Fatal(err)
				}
				logSize = info.Size()
			}
			// The log of the side files is empty: the reader wrote nothing ahead. Everything the
			// index mirrors is in the database file.
			if logSize != 0 {
				t.Errorf("the write-ahead log holds %d bytes; a reader writes nothing ahead", logSize)
			}
		})
	}
}
