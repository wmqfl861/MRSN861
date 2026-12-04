package enrollment

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/wmqfl861/MRSN861/internal/strictjson"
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
	enrollmentTable    = "mrsn_enrollment_requests"
	enrollmentSchemaV1 = 1
	migrationTable     = "mrsn_enrollment_requests_v1"
	// A caller-supplied DB can be shared with other components. Do not claim its
	// database-wide PRAGMA user_version. This table holds one enrollment-only version.
	createVersionSQL = `CREATE TABLE main.mrsn_enrollment_schema_version (
		version INTEGER PRIMARY KEY NOT NULL
	)`

	// SQLite permits NULL in a TEXT PRIMARY KEY. A BLOB declaration alone also does
	// not prevent TEXT values. Check storage classes before relying on either column.
	// For the timestamp CHECKs, validate the fixed ASCII shape and the whole-second
	// calendar independently (SQLite's date functions do not preserve nanoseconds).
	timeGlob       = `[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z`
	requestColumns = `(
		id TEXT PRIMARY KEY NOT NULL CHECK(typeof(id)='text' AND length(id)>0),
		status TEXT NOT NULL,
		payload_json TEXT NOT NULL,
		token_hash BLOB NOT NULL CHECK(typeof(token_hash)='blob' AND length(token_hash)=32),
		expires_at TEXT NOT NULL CHECK(length(expires_at)=30 AND expires_at GLOB '` + timeGlob + `'
			AND strftime('%Y-%m-%dT%H:%M:%S',substr(expires_at,1,19),'+0 seconds') IS substr(expires_at,1,19)),
		created_at TEXT NOT NULL CHECK(length(created_at)=30 AND created_at GLOB '` + timeGlob + `'
			AND strftime('%Y-%m-%dT%H:%M:%S',substr(created_at,1,19),'+0 seconds') IS substr(created_at,1,19)),
		substrate_setup_key_id TEXT NOT NULL DEFAULT '' CHECK(typeof(substrate_setup_key_id)='text')
	)`
	createTableSQL = `CREATE TABLE main.` + enrollmentTable + ` ` + requestColumns
	createIndexSQL = `CREATE INDEX main.idx_mrsn_enrollment_status_expiry ON ` + enrollmentTable + `(status, expires_at)`
	insertValues   = `(id,status,payload_json,token_hash,expires_at,created_at,substrate_setup_key_id) VALUES(?,?,?,?,?,?,?)`
	insertSQL      = `INSERT INTO main.` + enrollmentTable + insertValues
	selectSQL      = `SELECT status,payload_json,token_hash,expires_at,created_at,substrate_setup_key_id FROM main.` + enrollmentTable + ` WHERE id=?`
	// A swap cannot change the token hash, timestamps, or setup-key binding columns.
	swapSQL = `UPDATE main.` + enrollmentTable + ` SET status=?,payload_json=? WHERE id=? AND status=?`
	// The first key recorded in status expected wins across processes.
	bindSetupKeySQL = `UPDATE main.` + enrollmentTable + ` SET substrate_setup_key_id=? WHERE id=? AND status=? AND substrate_setup_key_id=''`
)

// The baseline used a nullable id and no setup-key column. Some databases later
// went through the ADD COLUMN path while newly created development databases had
// the NOT NULL id. No other schema is assumed safe to rebuild.
const (
	baselineTableSQL = `CREATE TABLE ` + enrollmentTable + ` (
		id TEXT PRIMARY KEY,
		status TEXT NOT NULL,
		payload_json TEXT NOT NULL,
		token_hash BLOB NOT NULL CHECK(length(token_hash)=32),
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL
	)`
	baselineKeyColumn  = ", substrate_setup_key_id TEXT NOT NULL DEFAULT ''"
	enrollmentIndexSQL = `CREATE INDEX idx_mrsn_enrollment_status_expiry ON ` + enrollmentTable + `(status, expires_at)`
)

// Init creates or upgrades the enrollment table and its index. Run this during an
// explicit application migration/startup step, not implicitly during a request.
func (s *SQLiteStore) Init() error {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("open enrollment migration connection: %w", err)
	}
	defer conn.Close()

	// BEGIN IMMEDIATE reserves the writer before reading either schema or version.
	// A deferred transaction would let two readers decide to do the same migration,
	// then fail on a write upgrade regardless of the driver's busy timeout.
	if _, err = conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("begin enrollment migration: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			if _, err := conn.ExecContext(ctx, `ROLLBACK`); err != nil {
				// Do not return a connection with uncertain transaction state to the pool.
				_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			}
		}
	}()
	if err = initEnrollmentSchema(ctx, conn); err != nil {
		return fmt.Errorf("initialize enrollment schema: %w", err)
	}
	if _, err = conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit enrollment migration: %w", err)
	}
	committed = true
	return nil
}

func initEnrollmentSchema(ctx context.Context, conn *sql.Conn) error {
	ddl, err := enrollmentTableDefinition(ctx, conn, enrollmentTable)
	if err != nil {
		return err
	}
	marker, err := enrollmentTableDefinition(ctx, conn, "mrsn_enrollment_schema_version")
	if err != nil {
		return err
	}
	if marker != "" {
		if canonicalEnrollmentDDL(marker) != canonicalEnrollmentDDL(strings.Replace(createVersionSQL, "main.", "", 1)) {
			return errors.New("unrecognized enrollment schema version table")
		}
		var count, version int
		if err := conn.QueryRowContext(ctx, `SELECT count(*), coalesce(max(version),0) FROM main.mrsn_enrollment_schema_version`).Scan(&count, &version); err != nil {
			return fmt.Errorf("read enrollment schema version: %w", err)
		}
		if count != 1 || version != enrollmentSchemaV1 {
			return fmt.Errorf("unsupported enrollment schema version: %d (%d version rows)", version, count)
		}
		switch canonicalEnrollmentDDL(ddl) {
		case canonicalEnrollmentDDL(`CREATE TABLE ` + enrollmentTable + " " + requestColumns),
			canonicalEnrollmentDDL(`CREATE TABLE "` + enrollmentTable + `" ` + requestColumns):
			indexPresent, err := inspectEnrollmentIndex(ctx, conn)
			if err != nil || indexPresent {
				return err
			}
			return createEnrollmentIndex(ctx, conn)
		default:
			return errors.New("versioned enrollment table is missing or has unexpected DDL")
		}
	}

	if ddl == "" {
		if _, err := conn.ExecContext(ctx, createTableSQL); err != nil {
			return fmt.Errorf("create enrollment table: %w", err)
		}
	} else {
		withKey, err := unversionedEnrollmentSchema(ddl)
		if err != nil {
			return err
		}
		if err := migrateEnrollmentRows(ctx, conn, withKey); err != nil {
			return err
		}
	}
	if err := createEnrollmentIndex(ctx, conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, createVersionSQL); err != nil {
		return fmt.Errorf("create enrollment schema version table: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO main.mrsn_enrollment_schema_version VALUES (?)`, enrollmentSchemaV1); err != nil {
		return fmt.Errorf("record enrollment schema version: %w", err)
	}
	return nil
}

func enrollmentTableDefinition(ctx context.Context, conn *sql.Conn, name string) (string, error) {
	var kind, ddl string
	err := conn.QueryRowContext(ctx, `SELECT type,sql FROM main.sqlite_schema WHERE name = ? COLLATE NOCASE AND type IN ('table','view')`, name).Scan(&kind, &ddl)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect %s: %w", name, err)
	}
	if kind != "table" {
		return "", fmt.Errorf("%s is not a table", name)
	}
	return ddl, nil
}

func canonicalEnrollmentDDL(ddl string) string {
	// The recognized declarations have no whitespace in SQL literals. Normalize
	// formatting, but don't ignore extra columns, constraints, or options.
	return strings.Join(strings.Fields(ddl), "")
}

func unversionedEnrollmentSchema(ddl string) (withKey bool, err error) {
	baseline := canonicalEnrollmentDDL(baselineTableSQL)
	added := strings.TrimSuffix(baseline, ")") + canonicalEnrollmentDDL(baselineKeyColumn) + ")"
	development := strings.Replace(added, "idTEXTPRIMARYKEY,", "idTEXTPRIMARYKEYNOTNULL,", 1)
	switch canonicalEnrollmentDDL(ddl) {
	case baseline:
		return false, nil
	case added, development:
		return true, nil
	default:
		return false, errors.New("unrecognized unversioned enrollment table; refusing to rebuild it")
	}
}

func inspectEnrollmentIndex(ctx context.Context, conn *sql.Conn) (bool, error) {
	var ddl string
	err := conn.QueryRowContext(ctx, `SELECT sql FROM main.sqlite_schema WHERE type='index' AND name='idx_mrsn_enrollment_status_expiry' COLLATE NOCASE`).Scan(&ddl)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect enrollment expiry index: %w", err)
	}
	if canonicalEnrollmentDDL(ddl) != canonicalEnrollmentDDL(enrollmentIndexSQL) {
		return false, errors.New("unexpected definition for the enrollment expiry index")
	}
	return true, nil
}

func createEnrollmentIndex(ctx context.Context, conn *sql.Conn) error {
	if _, err := conn.ExecContext(ctx, createIndexSQL); err != nil {
		return fmt.Errorf("create enrollment expiry index: %w", err)
	}
	return nil
}

func migrateEnrollmentRows(ctx context.Context, conn *sql.Conn, withKey bool) error {
	// A rebuild drops dependent indexes/triggers; even an injected DB with foreign
	// keys enabled could otherwise cascade deletes into unrelated tables.
	var unexpected int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM main.sqlite_schema
		WHERE tbl_name = ? AND type IN ('index','trigger') AND sql IS NOT NULL
		AND NOT (type = 'index' AND name = 'idx_mrsn_enrollment_status_expiry')`, enrollmentTable).Scan(&unexpected); err != nil {
		return fmt.Errorf("inspect enrollment indexes and triggers: %w", err)
	}
	if unexpected != 0 {
		return errors.New("unrecognized enrollment indexes or triggers; refusing to drop them")
	}
	if _, err := inspectEnrollmentIndex(ctx, conn); err != nil {
		return err
	}
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM main.sqlite_schema AS s
		JOIN pragma_foreign_key_list(s.name,'main') AS fk
		WHERE s.type = 'table' AND fk.[table] = ? COLLATE NOCASE`, enrollmentTable).Scan(&unexpected); err != nil {
		return fmt.Errorf("inspect enrollment foreign key references: %w", err)
	}
	if unexpected != 0 {
		return errors.New("foreign keys reference the enrollment table; refusing to rebuild it")
	}

	if _, err := conn.ExecContext(ctx, `CREATE TABLE main.`+migrationTable+` `+requestColumns); err != nil {
		return fmt.Errorf("create replacement enrollment table: %w", err)
	}
	if err := copyEnrollmentRows(ctx, conn, withKey); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `DROP TABLE main.`+enrollmentTable); err != nil {
		return fmt.Errorf("drop old enrollment table: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `ALTER TABLE main.`+migrationTable+` RENAME TO `+enrollmentTable); err != nil {
		return fmt.Errorf("install replacement enrollment table: %w", err)
	}
	return nil
}

func copyEnrollmentRows(ctx context.Context, conn *sql.Conn, withKey bool) error {
	keyColumn := `''`
	if withKey {
		keyColumn = "substrate_setup_key_id"
	}
	rows, err := conn.QueryContext(ctx, `SELECT rowid,id,status,payload_json,token_hash,expires_at,created_at,`+keyColumn+`
		FROM main.`+enrollmentTable+` ORDER BY rowid`)
	if err != nil {
		return fmt.Errorf("read unversioned enrollment rows: %w", err)
	}
	defer rows.Close()
	insert, err := conn.PrepareContext(ctx, `INSERT INTO main.`+migrationTable+insertValues)
	if err != nil {
		return fmt.Errorf("prepare enrollment migration insert: %w", err)
	}
	defer insert.Close()
	for rows.Next() {
		var rowid int64
		var id, status, payload, hash, expiry, creation, key any
		if err := rows.Scan(&rowid, &id, &status, &payload, &hash, &expiry, &creation, &key); err != nil {
			return fmt.Errorf("read unversioned enrollment row: %w", err)
		}
		// Scan as any: scanning TEXT into []byte or a BLOB into string would silently
		// convert storage classes. The legacy schema allowed both corrupt values.
		idText, idOK := id.(string)
		statusText, statusOK := status.(string)
		data, dataOK := payload.(string)
		token, tokenOK := hash.([]byte)
		expires, expiresOK := expiry.(string)
		created, createdOK := creation.(string)
		setupKey, keyOK := key.(string)
		if !idOK || strings.TrimSpace(idText) == "" || !statusOK || !dataOK || !tokenOK || len(token) != sha256.Size || !expiresOK || !createdOK || !keyOK {
			return fmt.Errorf("enrollment rowid %d: invalid required column value or storage class", rowid)
		}
		expiresAt, err := parseUnversionedEnrollmentTime(expires)
		if err != nil {
			return fmt.Errorf("enrollment rowid %d: invalid expires_at: %w", rowid, err)
		}
		createdAt, err := parseUnversionedEnrollmentTime(created)
		if err != nil {
			return fmt.Errorf("enrollment rowid %d: invalid created_at: %w", rowid, err)
		}
		next, data, err := migratedEnrollmentPayload(idText, Status(statusText), data, setupKey, createdAt, expiresAt, withKey)
		if err != nil {
			return fmt.Errorf("enrollment rowid %d: %w", rowid, err)
		}
		if _, err := insert.ExecContext(ctx, idText, string(next), data, token, formatStoredTime(expiresAt), formatStoredTime(createdAt), setupKey); err != nil {
			return fmt.Errorf("copy enrollment rowid %d: %w", rowid, err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate unversioned enrollment rows: %w", err)
	}
	return nil
}

func parseUnversionedEnrollmentTime(text string) (time.Time, error) {
	const baselineLayout = "2006-01-02T15:04:05.999999999Z07:00"
	at, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}, err
	}
	// Both writers stored UTC; require one of their exact round trips. In
	// particular, time.Parse alone can accept more than nine fractional digits.
	if text != formatStoredTime(at) && text != at.UTC().Format(baselineLayout) {
		return time.Time{}, errors.New("not a baseline or fixed-width UTC timestamp")
	}
	return at.UTC(), nil
}

func migratedEnrollmentPayload(id string, status Status, data, setupKey string, createdAt, expiresAt time.Time, withKey bool) (Status, string, error) {
	var r Request
	if err := json.Unmarshal([]byte(data), &r); err != nil {
		return "", "", fmt.Errorf("decode enrollment payload: %w", err)
	}
	if id != r.ID || status != r.Status {
		return "", "", errors.New("enrollment payload id or status disagrees with its columns")
	}
	// Keep audit data and any other fields not represented by Request; synchronize
	// only the status and timestamps whose authoritative values live in columns.
	var payload map[string]json.RawMessage
	if err := strictjson.Decode([]byte(data), &payload); err != nil {
		return "", "", fmt.Errorf("decode enrollment fields: %w", err)
	}
	// Known fields were written under their JSON tag. A lone case variant is
	// ambiguous too, especially if we were to insert its canonical key below.
	requestType := reflect.TypeFor[Request]()
	for i := range requestType.NumField() {
		name, _, _ := strings.Cut(requestType.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		if _, ok := payload[name]; ok {
			continue // strictjson already rejected any simultaneous variant
		}
		for key := range payload {
			if strings.EqualFold(key, name) {
				return "", "", fmt.Errorf("noncanonical enrollment field %q", key)
			}
		}
	}
	observedPeer := withKey && r.ActivatedAt != nil && !r.ActivatedAt.IsZero() && idPattern.MatchString(r.SubstratePeerID)
	hasReferences := setupKey != "" || r.SubstratePeerID != ""
	next := status
	switch status {
	case StatusPending, StatusApproved:
		if hasReferences {
			// A real unfinished request has no substrate references yet. Do not hand
			// unexpected ones to either the provisioner or the ordinary cleaner.
			next = StatusLegacyReconciliation
		} else if !withKey || !idPattern.MatchString(r.DeviceID) || !validUnversionedDeviceKey(r, payload["device_public_key"]) {
			next = StatusExpired // keep original expiry/audit metadata; require re-enrollment
		}
	case "CONSUMED":
		// The legacy service let the device supply the peer ID. Preserve it so an
		// owner can independently verify and reconcile it, never as authorization.
		next = StatusExpired
		if hasReferences {
			next = StatusLegacyReconciliation
		}
	case StatusActive, StatusProvisioning:
		if !withKey {
			return "", "", fmt.Errorf("status %q did not exist in the baseline schema", status)
		}
		if (status == StatusActive || r.SubstratePeerID != "") && !observedPeer {
			next = StatusLegacyReconciliation
		}
	case StatusRejected, StatusExpired, StatusRevoked:
		if r.SubstratePeerID != "" && !observedPeer {
			next = StatusLegacyReconciliation
		}
	default:
		return "", "", fmt.Errorf("unknown unversioned enrollment status %q", status)
	}

	for name, value := range map[string]any{"status": next, "created_at": createdAt, "expires_at": expiresAt} {
		encoded, err := json.Marshal(value)
		if err != nil {
			return "", "", fmt.Errorf("encode enrollment %s: %w", name, err)
		}
		payload[name] = encoded
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", "", fmt.Errorf("encode migrated enrollment payload: %w", err)
	}
	return next, string(encoded), nil
}

func validUnversionedDeviceKey(r Request, raw json.RawMessage) bool {
	// Decoding JSON into [32]byte silently pads, truncates and accepts null
	// elements. Verify the development writer's original representation.
	var entries []*byte
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) != len(r.DevicePublicKey) {
		return false
	}
	for i, b := range entries {
		if b == nil || *b != r.DevicePublicKey[i] {
			return false
		}
	}
	return validDevicePublicKey(r.DevicePublicKey[:]) && r.DeviceKeyFingerprint == fmt.Sprintf("%x", sha256.Sum256(r.DevicePublicKey[:]))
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
	var status Status
	var payload, expires, created, setupKey string
	var hash any
	err := s.db.QueryRow(selectSQL, id).Scan(&status, &payload, &hash, &expires, &created, &setupKey)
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
	if r.Status != status {
		return Request{}, errors.New("stored enrollment status disagrees with its payload")
	}
	// These values come from columns that the swap never writes.
	token, ok := hash.([]byte)
	if !ok || len(token) != len(r.TokenHash) {
		return Request{}, errors.New("stored enrollment token hash is not a 32-byte BLOB")
	}
	if r.ExpiresAt, err = time.Parse(storedTimeLayout, expires); err != nil {
		return Request{}, fmt.Errorf("stored enrollment expiry: %w", err)
	}
	if r.CreatedAt, err = time.Parse(storedTimeLayout, created); err != nil {
		return Request{}, fmt.Errorf("stored enrollment creation: %w", err)
	}
	copy(r.TokenHash[:], token)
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
