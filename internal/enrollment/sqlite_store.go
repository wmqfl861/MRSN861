package enrollment

import (
	"database/sql"
	"encoding/json"
	"fmt"
)

// SQLiteStore is a durable Store implementation. The caller supplies a database/sql
// connection with a SQLite driver registered by the application. MRSN does not
// hard-code or vendor a cloud-provider-specific database service.
type SQLiteStore struct{ db *sql.DB }

func NewSQLiteStore(db *sql.DB) (*SQLiteStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: database connection is required", ErrInvalidInput)
	}
	return &SQLiteStore{db: db}, nil
}

// Init creates the enrollment table and indexes. Run this during an explicit
// application migration/startup step, not implicitly during a request.
func (s *SQLiteStore) Init() error {
	const schema = `CREATE TABLE IF NOT EXISTS mrsn_enrollment_requests (
		id TEXT PRIMARY KEY,
		status TEXT NOT NULL,
		payload_json TEXT NOT NULL,
		token_hash BLOB NOT NULL CHECK(length(token_hash)=32),
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL
	)`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("create enrollment table: %w", err)
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_mrsn_enrollment_status_expiry ON mrsn_enrollment_requests(status, expires_at)`); err != nil {
		return fmt.Errorf("create enrollment expiry index: %w", err)
	}
	return nil
}

func (s *SQLiteStore) Create(r Request) error {
	payload, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode enrollment request: %w", err)
	}
	_, err = s.db.Exec(`INSERT INTO mrsn_enrollment_requests(id,status,payload_json,token_hash,expires_at,created_at) VALUES(?,?,?,?,?,?)`, r.ID, string(r.Status), string(payload), r.TokenHash[:], r.ExpiresAt.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"), r.CreatedAt.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"))
	if err != nil {
		return fmt.Errorf("insert enrollment request: %w", err)
	}
	return nil
}

func (s *SQLiteStore) Get(id string) (Request, error) {
	var payload string
	var hash []byte
	err := s.db.QueryRow(`SELECT payload_json,token_hash FROM mrsn_enrollment_requests WHERE id=?`, id).Scan(&payload, &hash)
	if err == sql.ErrNoRows {
		return Request{}, ErrNotFound
	}
	if err != nil {
		return Request{}, fmt.Errorf("read enrollment request: %w", err)
	}
	var r Request
	if err = json.Unmarshal([]byte(payload), &r); err != nil {
		return Request{}, fmt.Errorf("decode enrollment request: %w", err)
	}
	if len(hash) != len(r.TokenHash) {
		return Request{}, fmt.Errorf("stored enrollment token hash has invalid length")
	}
	copy(r.TokenHash[:], hash)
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
	result, err := s.db.Exec(`UPDATE mrsn_enrollment_requests SET status=?,payload_json=?,token_hash=?,expires_at=? WHERE id=? AND status=?`, string(next.Status), string(payload), next.TokenHash[:], next.ExpiresAt.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"), id, string(expected))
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
