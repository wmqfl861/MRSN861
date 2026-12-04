package enrollment

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // registers the pinned driver, named "sqlite"
)

// SQLiteStore is a durable Store implementation over a caller-supplied database/sql
// connection, normally one from OpenSQLite. MRSN does not hard-code or vendor a
// cloud-provider-specific database service.
type SQLiteStore struct{ db *sql.DB }

func NewSQLiteStore(db *sql.DB) (*SQLiteStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: database connection is required", ErrInvalidInput)
	}
	return &SQLiteStore{db: db}, nil
}

// sqliteOpenOptions are the validated connection parameters of the pinned driver.
//   - _busy_timeout: how long a writer waits for the database lock before it fails with
//     SQLITE_BUSY. The driver sets none, and without it a contended swap can fail for
//     every caller at once.
//   - _journal_mode=WAL: readers do not block the writer and the writer does not block
//     readers.
//
// Everything else stays at the driver's defaults, in particular synchronous=FULL: the
// store only runs short statements, so flushing every commit costs nothing.
const sqliteOpenOptions = "_busy_timeout=10000&_journal_mode=WAL"

const sqliteOpenTimeout = 5 * time.Second

// OpenSQLite opens, creating it if necessary, the SQLite database at path on the pinned
// driver, configured the way the store needs it. The database is contacted at once, so a
// path that cannot be opened fails here instead of on the first statement.
func OpenSQLite(path string) (*sql.DB, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: database path required", ErrInvalidInput)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	// A file: URI keeps a '#' or a '?' in the path out of the connection parameters.
	name := filepath.ToSlash(abs)
	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	dsn := (&url.URL{Scheme: "file", Path: name, RawQuery: sqliteOpenOptions}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpenTimeout)
	defer cancel()
	if err = db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("open sqlite database %s: %w", abs, err)
	}
	return db, nil
}

// storedTimeLayout is fixed width and UTC, so text order equals time order for the
// (status, expires_at) index and for any "expires before" range query.
const storedTimeLayout = "2006-01-02T15:04:05.000000000Z"

func formatStoredTime(t time.Time) string { return t.UTC().Format(storedTimeLayout) }

const (
	// SQLite accepts NULL in a TEXT PRIMARY KEY, so id needs NOT NULL as well.
	createTableSQL = `CREATE TABLE IF NOT EXISTS mrsn_enrollment_requests (
	id TEXT PRIMARY KEY NOT NULL,
	status TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	token_hash BLOB NOT NULL CHECK(length(token_hash)=32),
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	substrate_setup_key_id TEXT NOT NULL DEFAULT ''
)`
	createIndexSQL = `CREATE INDEX IF NOT EXISTS idx_mrsn_enrollment_status_expiry ON mrsn_enrollment_requests(status, expires_at)`
	// Tables created before the setup-key binding existed get the column from Init.
	setupKeyPresentSQL   = `SELECT count(*) FROM pragma_table_info('mrsn_enrollment_requests') WHERE name = 'substrate_setup_key_id'`
	addSetupKeyColumnSQL = `ALTER TABLE mrsn_enrollment_requests ADD COLUMN substrate_setup_key_id TEXT NOT NULL DEFAULT ''`
	insertSQL            = `INSERT INTO mrsn_enrollment_requests(id,status,payload_json,token_hash,expires_at,created_at,substrate_setup_key_id) VALUES(?,?,?,?,?,?,?)`
	selectSQL            = `SELECT payload_json,token_hash,expires_at,substrate_setup_key_id FROM mrsn_enrollment_requests WHERE id=?`
	// The swap changes only the status and the payload: token_hash and expires_at are
	// written once, at Create, and the setup-key binding only by BindSetupKey.
	swapSQL = `UPDATE mrsn_enrollment_requests SET status=?,payload_json=? WHERE id=? AND status=?`
	// The binding is written only for a request that is in status expected and has no key
	// yet, so the first key recorded wins across processes.
	bindSetupKeySQL = `UPDATE mrsn_enrollment_requests SET substrate_setup_key_id=? WHERE id=? AND status=? AND substrate_setup_key_id=''`
)

// Init creates or upgrades the enrollment table and its index. Run this during an
// explicit application migration/startup step, not implicitly during a request.
func (s *SQLiteStore) Init() error {
	if _, err := s.db.Exec(createTableSQL); err != nil {
		return fmt.Errorf("create enrollment table: %w", err)
	}
	if _, err := s.db.Exec(createIndexSQL); err != nil {
		return fmt.Errorf("create enrollment expiry index: %w", err)
	}
	var present int
	if err := s.db.QueryRow(setupKeyPresentSQL).Scan(&present); err != nil {
		return fmt.Errorf("inspect enrollment table: %w", err)
	}
	if present == 0 {
		if _, err := s.db.Exec(addSetupKeyColumnSQL); err != nil {
			return fmt.Errorf("add enrollment setup key column: %w", err)
		}
	}
	return nil
}

func (s *SQLiteStore) Create(r Request) error {
	payload, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode enrollment request: %w", err)
	}
	_, err = s.db.Exec(insertSQL, r.ID, string(r.Status), string(payload), r.TokenHash[:], formatStoredTime(r.ExpiresAt), formatStoredTime(r.CreatedAt), r.SubstrateSetupKeyID)
	if err != nil {
		// Drivers report a primary-key violation with driver-specific error types. Rather
		// than parse them, read the row back: if the ID is taken, the insert lost that race.
		// An insert that failed for another reason on a taken ID is reported as a conflict too.
		if _, getErr := s.Get(r.ID); getErr == nil {
			return fmt.Errorf("%w: enrollment request %s already exists", ErrConflict, r.ID)
		}
		return fmt.Errorf("insert enrollment request: %w", err)
	}
	return nil
}

func (s *SQLiteStore) Get(id string) (Request, error) {
	var payload, expires, setupKey string
	var hash []byte
	err := s.db.QueryRow(selectSQL, id).Scan(&payload, &hash, &expires, &setupKey)
	if errors.Is(err, sql.ErrNoRows) {
		return Request{}, ErrNotFound
	}
	if err != nil {
		return Request{}, fmt.Errorf("read enrollment request: %w", err)
	}
	var r Request
	if err = json.Unmarshal([]byte(payload), &r); err != nil {
		return Request{}, fmt.Errorf("decode enrollment request: %w", err)
	}
	if r.ID != id {
		return Request{}, fmt.Errorf("stored enrollment payload does not belong to id %q", id)
	}
	// The token hash, the expiry and the setup-key binding come from columns that the
	// swap never writes, so none of them can be changed through a payload update.
	if len(hash) != len(r.TokenHash) {
		return Request{}, fmt.Errorf("stored enrollment token hash has invalid length")
	}
	if r.ExpiresAt, err = time.Parse(storedTimeLayout, expires); err != nil {
		return Request{}, fmt.Errorf("stored enrollment expiry: %w", err)
	}
	copy(r.TokenHash[:], hash)
	r.SubstrateSetupKeyID = setupKey
	return r, nil
}

func (s *SQLiteStore) CompareAndSwap(id string, expected Status, next Request) error {
	if next.ID != id {
		return ErrInvalidInput
	}
	payload, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("encode enrollment request: %w", err)
	}
	result, err := s.db.Exec(swapSQL, string(next.Status), string(payload), id, string(expected))
	if err != nil {
		return fmt.Errorf("compare-and-swap enrollment request: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read compare-and-swap result: %w", err)
	}
	if n == 1 {
		return nil
	}
	if _, err = s.Get(id); err != nil {
		return err
	}
	return ErrConflict
}

func (s *SQLiteStore) BindSetupKey(id string, expected Status, keyID string) error {
	if keyID == "" {
		return ErrInvalidInput
	}
	result, err := s.db.Exec(bindSetupKeySQL, keyID, id, string(expected))
	if err != nil {
		return fmt.Errorf("bind enrollment setup key: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read setup key binding result: %w", err)
	}
	if n == 1 {
		return nil
	}
	r, err := s.Get(id)
	if err != nil {
		return err
	}
	if r.SubstrateSetupKeyID == keyID {
		return nil // the same key again, whatever the status is now
	}
	return ErrConflict
}
