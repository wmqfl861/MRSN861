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
	"os"
	"path/filepath"
	"reflect"
	"slices"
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
const sqliteBusyTimeout = "_busy_timeout=10000"

const sqliteOpenOptions = sqliteBusyTimeout + "&_journal_mode=WAL"

const sqliteOpenTimeout = 5 * time.Second

// OpenSQLite opens, creating it if necessary, the SQLite database at path on the pinned
// driver, configured the way the store needs it. The database is contacted at once, so a
// path that cannot be opened fails here instead of on the first statement.
func OpenSQLite(path string) (*sql.DB, error) {
	abs, err := databasePath(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", sqliteURI(abs, sqliteOpenOptions))
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	return contactDatabase(db, abs)
}

// OpenSQLiteReadOnly opens an existing SQLite database at path to read it, on the pinned
// driver and with the busy timeout of the store. It does not create the file, and it changes
// nothing in it: not the journal mode, which the opener of the service sets, and not the schema.
// It is for a command that only inspects the store.
//
// What that means is exact. The database file is left as it is, and every write to the
// database through the connection fails: mode=ro protects the database file. It is no promise
// about the directory, which the side files below may change, and it says nothing about a TEMP
// database of the connection's own, which nothing here creates. A database in the write-ahead
// log mode is opened as one, and SQLite uses, and may create, the two side files that any reader
// of such a database needs, the log and its index, next to it. Beside a database the service
// left closed the reader creates them and leaves them there, and writes nothing ahead; beside a
// database the service is writing to, they are the service's and the reader reads through them.
//
// Where nothing may be written next to the database, read a copy of it, and take the copy with
// SQLite's own backup. The database file alone is not the store while the service runs: the log
// holds what was committed since the last checkpoint, and a copy of the file alone reports a
// state the store no longer has, with nothing to show for it.
//
// A path without a database is an error that matches os.ErrNotExist; a directory is refused.
// That the path is a regular file is checked before the database is opened, and the check
// follows a symbolic link.
func OpenSQLiteReadOnly(path string) (*sql.DB, error) {
	abs, err := databasePath(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database %s: %w", abs, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("open sqlite database %s: not a regular file", abs)
	}
	db, err := sql.Open("sqlite", sqliteURI(abs, "mode=ro&"+sqliteBusyTimeout))
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	return contactDatabase(db, abs)
}

// databasePath is the absolute path of the database the caller named.
func databasePath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("%w: database path required", ErrInvalidInput)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve database path: %w", err)
	}
	return abs, nil
}

// sqliteURI is the file: URI of an absolute path with the given connection parameters. A file:
// URI keeps a '#', a '?' or a '%' in the path out of the connection parameters.
func sqliteURI(path, options string) string {
	name := filepath.ToSlash(path)
	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	return (&url.URL{Scheme: "file", Path: name, RawQuery: options}).String()
}

// contactDatabase reaches the database, so that a path that cannot be opened fails here instead
// of on the first statement.
func contactDatabase(db *sql.DB, path string) (*sql.DB, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpenTimeout)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("open sqlite database %s: %w", path, err)
	}
	return db, nil
}

// queryRower and queryer are what a connection, a transaction and a pool have in common for
// the reads of the store.
type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type queryer interface {
	queryRower
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// ReadCurrent reads every request of a database that is at the current schema version, the
// oldest first; two created at the same instant are ordered by ID. It is for a command that
// only inspects the store, and it writes nothing.
//
// Everything it reads is one state of the store. The rows come from one statement, and the
// checks of the schema and that statement share one read transaction: a request that the
// service changes, adds or removes meanwhile is seen before or after the change, never one row
// from before the change with another from after it.
//
// The database has to be one Init leaves alone: the version marker says 3, and the request
// table, the audit table and the index are the ones the store writes. A database at another
// version is not read, because its records do not mean what the current ones do. A request
// table that is not the real one is not read either: its rows might all pass by never being
// read, and answer with an empty store. A row is checked exactly as Get checks it, so a row that
// Get refuses is an error and never a request left out.
// betweenSchemaAndRows runs where its name says, inside the read of ReadCurrent. Nothing sets
// it but a test, which changes the store there, on another connection, to see that the rows a
// read returns belong to the state the schema was checked in.
var betweenSchemaAndRows func()

func ReadCurrent(db *sql.DB) ([]Request, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: database connection is required", ErrInvalidInput)
	}
	var out []Request
	err := inOneRead(db, func(ctx context.Context, q queryer) (err error) {
		if err := checkCurrentSchema(ctx, q); err != nil {
			return err
		}
		if betweenSchemaAndRows != nil {
			betweenSchemaAndRows()
		}
		out, err = readAll(ctx, q)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// inOneRead runs read inside one read transaction of the database, so that everything it reads
// is one state of the store. The transaction writes nothing, and takes no lock to write with:
// it is begun as a read-only one, so that a connection set to begin its transactions with the
// write lock held (_txlock) does not hold it for the whole read.
func inOneRead(db *sql.DB, read func(ctx context.Context, q queryer) error) error {
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("begin reading the enrollment records: %w", err)
	}
	if err := read(ctx, tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("end reading the enrollment records: %w", err)
	}
	return nil
}

// checkCurrentSchema is Init's inspection of a database at the current version, read-only. It
// refuses what Init refuses there, and what Init would write to: Init succeeds on a database
// exactly when it has nothing to change in it, and that is the database this reader reads.
func checkCurrentSchema(ctx context.Context, q queryRower) error {
	present, version, err := markerVersion(ctx, q)
	if err != nil {
		return err
	}
	if !present {
		return errors.New("no enrollment schema: the database was never initialized, or it is no enrollment database")
	}
	if version != enrollmentSchemaV3 {
		return fmt.Errorf("enrollment schema version %d, and this reader reads version %d: upgrade it with the enrollment service", version, enrollmentSchemaV3)
	}
	if err := rejectEnrollmentTriggers(ctx, q, versionTable); err != nil {
		return err
	}
	ddl, err := enrollmentTableDefinition(ctx, q, enrollmentTable)
	if err != nil {
		return err
	}
	switch canonicalEnrollmentDDL(ddl) {
	case canonicalEnrollmentDDL(`CREATE TABLE ` + enrollmentTable + " " + requestColumns),
		canonicalEnrollmentDDL(`CREATE TABLE "` + enrollmentTable + `" ` + requestColumns):
	default:
		return errors.New("the enrollment request table is missing or is not the table the store writes")
	}
	audit, err := enrollmentTableDefinition(ctx, q, auditTable)
	if err != nil {
		return err
	}
	if canonicalEnrollmentDDL(audit) != canonicalEnrollmentDDL(strings.Replace(createAuditSQL, "main.", "", 1)) {
		return errors.New("the enrollment audit table is missing or is not the table the store writes")
	}
	indexPresent, err := inspectEnrollmentIndex(ctx, q)
	if err != nil {
		return err
	}
	if !indexPresent {
		return errors.New("the enrollment expiry index is missing")
	}
	return nil
}

// markerVersion is the version marker as Init reads it: whether there is one, and which version
// it names. A marker table that is not the one the store writes, or that has other than one
// row, is an error and not a version. A marker that names 0 is present: it is a version nothing
// supports, not a database that was never versioned.
func markerVersion(ctx context.Context, q queryRower) (present bool, version int, err error) {
	marker, err := enrollmentTableDefinition(ctx, q, versionTable)
	if err != nil {
		return false, 0, err
	}
	if marker == "" {
		return false, 0, nil
	}
	if canonicalEnrollmentDDL(marker) != canonicalEnrollmentDDL(strings.Replace(createVersionSQL, "main.", "", 1)) {
		return false, 0, errors.New("unrecognized enrollment schema version table")
	}
	version, err = readEnrollmentVersion(ctx, q)
	if err != nil {
		return false, 0, err
	}
	return true, version, nil
}

// storedTimeLayout is fixed width and UTC, so text order equals time order for the
// (status, expires_at) index and for any "expires before" range query.
const storedTimeLayout = "2006-01-02T15:04:05.000000000Z"

func formatStoredTime(t time.Time) string { return t.UTC().Format(storedTimeLayout) }

const (
	enrollmentTable    = "mrsn_enrollment_requests"
	versionTable       = "mrsn_enrollment_schema_version"
	enrollmentSchemaV1 = 1
	enrollmentSchemaV2 = 2
	enrollmentSchemaV3 = 3
	migrationTable     = "mrsn_enrollment_requests_v3"
	auditTable         = "mrsn_enrollment_legacy_audit"
	version2AuditTable = "mrsn_enrollment_v2_audit"
	// A caller-supplied DB can be shared with other components. Do not claim its
	// database-wide PRAGMA user_version. This table holds one enrollment-only version.
	createVersionSQL = `CREATE TABLE main.` + versionTable + ` (
		version INTEGER PRIMARY KEY NOT NULL
	)`
	// Separate historical evidence from the live request and its mutable payload.
	auditColumns = ` (
		id TEXT PRIMARY KEY NOT NULL,
		payload_json TEXT NOT NULL,
		substrate_setup_key_id TEXT NOT NULL
	)`
	createAuditSQL    = `CREATE TABLE main.` + auditTable + auditColumns
	auditInsertValues = ` (id, payload_json, substrate_setup_key_id) VALUES (?, ?, ?)`
	insertAuditSQL    = `INSERT INTO main.` + auditTable + auditInsertValues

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
	// created_at is stored in a fixed-width UTC layout, so its text order is the order of time.
	// One statement reads the whole store: one statement is one state of it.
	listSQL = `SELECT id,status,payload_json,token_hash,expires_at,created_at,substrate_setup_key_id FROM main.` + enrollmentTable + ` ORDER BY created_at, id`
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
	present, version, err := markerVersion(ctx, conn)
	if err != nil {
		return err
	}
	if present {
		if version != enrollmentSchemaV1 && version != enrollmentSchemaV2 && version != enrollmentSchemaV3 {
			return fmt.Errorf("unsupported enrollment schema version: %d", version)
		}
		if err := rejectEnrollmentTriggers(ctx, conn, versionTable); err != nil {
			return err
		}
		switch canonicalEnrollmentDDL(ddl) {
		case canonicalEnrollmentDDL(`CREATE TABLE ` + enrollmentTable + " " + requestColumns),
			canonicalEnrollmentDDL(`CREATE TABLE "` + enrollmentTable + `" ` + requestColumns):
		default:
			return errors.New("versioned enrollment table is missing or has unexpected DDL")
		}
	}
	if version >= enrollmentSchemaV2 {
		audit, err := enrollmentTableDefinition(ctx, conn, auditTable)
		if err != nil {
			return err
		}
		if canonicalEnrollmentDDL(audit) != canonicalEnrollmentDDL(strings.Replace(createAuditSQL, "main.", "", 1)) {
			return errors.New("enrollment audit table is missing or has unexpected DDL")
		}
	}
	if version == enrollmentSchemaV3 {
		indexPresent, err := inspectEnrollmentIndex(ctx, conn)
		if err != nil || indexPresent {
			return err
		}
		return createEnrollmentIndex(ctx, conn)
	}

	// An existing request table is about to be rebuilt. Refuse dependent
	// triggers, in the durable and in the connection-local schema, before this
	// transaction creates anything, so the caller learns the actual obstacle.
	if ddl != "" {
		if err := rejectEnrollmentTriggers(ctx, conn, enrollmentTable); err != nil {
			return err
		}
	}

	// A v2 database may already contain original records from its previous
	// upgrade. Keep those records intact and archive the v2 rows separately.
	archiveTable := auditTable
	if version == enrollmentSchemaV2 {
		archiveTable = version2AuditTable
	}
	if _, err := conn.ExecContext(ctx, `CREATE TABLE main.`+archiveTable+auditColumns); err != nil {
		return fmt.Errorf("create enrollment migration audit table: %w", err)
	}
	if ddl == "" {
		if _, err := conn.ExecContext(ctx, createTableSQL); err != nil {
			return fmt.Errorf("create enrollment table: %w", err)
		}
	} else {
		withKey := version != 0
		if !withKey {
			withKey, err = unversionedEnrollmentSchema(ddl)
			if err != nil {
				return err
			}
		}
		if err := migrateEnrollmentRows(ctx, conn, withKey, archiveTable); err != nil {
			return err
		}
	}
	if err := createEnrollmentIndex(ctx, conn); err != nil {
		return err
	}
	if version != 0 {
		if _, err := conn.ExecContext(ctx, `UPDATE main.`+versionTable+` SET version = ? WHERE version = ?`, enrollmentSchemaV3, version); err != nil {
			return fmt.Errorf("update enrollment schema version: %w", err)
		}
	} else {
		if _, err := conn.ExecContext(ctx, createVersionSQL); err != nil {
			return fmt.Errorf("create enrollment schema version table: %w", err)
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO main.`+versionTable+` VALUES (?)`, enrollmentSchemaV3); err != nil {
			return fmt.Errorf("record enrollment schema version: %w", err)
		}
	}
	observedVersion, err := readEnrollmentVersion(ctx, conn)
	if err != nil {
		return err
	}
	if observedVersion != enrollmentSchemaV3 {
		return fmt.Errorf("enrollment schema version did not advance to %d", enrollmentSchemaV3)
	}
	return nil
}

func readEnrollmentVersion(ctx context.Context, q queryRower) (int, error) {
	var count, version int
	if err := q.QueryRowContext(ctx, `SELECT count(*), coalesce(max(version),0) FROM main.`+versionTable).Scan(&count, &version); err != nil {
		return 0, fmt.Errorf("read enrollment schema version: %w", err)
	}
	if count != 1 {
		return 0, fmt.Errorf("expected one enrollment schema version row, found %d", count)
	}
	return version, nil
}

func rejectEnrollmentTriggers(ctx context.Context, q queryRower, table string) error {
	var count int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM (
		SELECT type, tbl_name FROM main.sqlite_schema
		UNION ALL SELECT type, tbl_name FROM temp.sqlite_schema
	) WHERE type = 'trigger' AND tbl_name = ? COLLATE NOCASE`, table).Scan(&count); err != nil {
		return fmt.Errorf("inspect enrollment triggers: %w", err)
	}
	if count != 0 {
		return fmt.Errorf("unexpected trigger on %s", table)
	}
	return nil
}

func enrollmentTableDefinition(ctx context.Context, q queryRower, name string) (string, error) {
	var kind, ddl string
	err := q.QueryRowContext(ctx, `SELECT type,sql FROM main.sqlite_schema WHERE name = ? COLLATE NOCASE AND type IN ('table','view')`, name).Scan(&kind, &ddl)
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
	// Ignore formatting only between SQL tokens. Make whitespace in a quoted
	// literal or identifier significant, and never merge adjacent words.
	var tokens []string
	for i := 0; i < len(ddl); {
		start := i
		switch c := ddl[i]; c {
		case ' ', '\t', '\r', '\n', '\f':
			i++
			continue
		case '\'', '"', '`':
			i++
			for i < len(ddl) {
				end := ddl[i] == c
				i++
				if end {
					if i == len(ddl) || ddl[i] != c {
						break
					}
					i++ // escaped quote
				}
			}
		default:
			i++
			if sqlWordByte(c) {
				for i < len(ddl) && sqlWordByte(ddl[i]) {
					i++
				}
			}
		}
		tokens = append(tokens, ddl[start:i])
	}
	return strings.Join(tokens, "\x00")
}

func sqlWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c >= 0x80
}

func unversionedEnrollmentSchema(ddl string) (withKey bool, err error) {
	added := strings.TrimSuffix(baselineTableSQL, ")") + baselineKeyColumn + ")"
	development := strings.Replace(added, "id TEXT PRIMARY KEY,", "id TEXT PRIMARY KEY NOT NULL,", 1)
	switch canonicalEnrollmentDDL(ddl) {
	case canonicalEnrollmentDDL(baselineTableSQL):
		return false, nil
	case canonicalEnrollmentDDL(added), canonicalEnrollmentDDL(development):
		return true, nil
	default:
		return false, errors.New("unrecognized unversioned enrollment table; refusing to rebuild it")
	}
}

func inspectEnrollmentIndex(ctx context.Context, q queryRower) (bool, error) {
	var ddl string
	err := q.QueryRowContext(ctx, `SELECT sql FROM main.sqlite_schema WHERE type='index' AND name='idx_mrsn_enrollment_status_expiry' COLLATE NOCASE`).Scan(&ddl)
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

func migrateEnrollmentRows(ctx context.Context, conn *sql.Conn, withKey bool, archiveTable string) error {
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
	if err := copyEnrollmentRows(ctx, conn, withKey, archiveTable); err != nil {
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

func copyEnrollmentRows(ctx context.Context, conn *sql.Conn, withKey bool, archiveTable string) error {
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
	archive, err := conn.PrepareContext(ctx, `INSERT INTO main.`+archiveTable+auditInsertValues)
	if err != nil {
		return fmt.Errorf("prepare enrollment audit insert: %w", err)
	}
	defer archive.Close()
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
		next, err := migrateEnrollmentRequest(idText, Status(statusText), data, setupKey, createdAt, expiresAt, withKey)
		if err != nil {
			return fmt.Errorf("enrollment rowid %d: %w", rowid, err)
		}
		if _, err := archive.ExecContext(ctx, idText, data, setupKey); err != nil {
			return fmt.Errorf("archive enrollment rowid %d: %w", rowid, err)
		}
		encoded, err := json.Marshal(next)
		if err != nil {
			return fmt.Errorf("encode migrated enrollment rowid %d: %w", rowid, err)
		}
		if _, err := insert.ExecContext(ctx, idText, string(next.Status), string(encoded), token, formatStoredTime(expiresAt), formatStoredTime(createdAt), setupKey); err != nil {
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

// An explicit field shadows Request's fixed array while decoding. The original
// representation is needed to distinguish absent, short and null-padded keys.
type storedRequestPayload struct {
	Request
	Key json.RawMessage `json:"device_public_key"`
}

func decodeStoredRequest(data string) (Request, bool, error) {
	var payload storedRequestPayload
	if err := strictjson.DecodeExtensible([]byte(data), &payload); err != nil {
		return Request{}, false, fmt.Errorf("decode enrollment payload: %w", err)
	}
	key, valid := decodeStoredDeviceKey(payload.Key)
	payload.Request.DevicePublicKey = key
	return payload.Request, valid, nil
}

func decodeStoredDeviceKey(raw json.RawMessage) ([32]byte, bool) {
	var key [32]byte
	var entries []*byte
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) != len(key) {
		return key, false
	}
	for i, b := range entries {
		if b == nil {
			return [32]byte{}, false
		}
		key[i] = *b
	}
	return key, true
}

func migrateEnrollmentRequest(id string, status Status, data, setupKey string, createdAt, expiresAt time.Time, withKey bool) (Request, error) {
	r, keyEncoded, err := decodeStoredRequest(data)
	if err != nil {
		return Request{}, err
	}
	if id != r.ID || status != r.Status {
		return Request{}, errors.New("enrollment payload id or status disagrees with its columns")
	}
	// The historical writers used canonical JSON tags. Preserve unfamiliar fields
	// in the audit table only; don't reinterpret alternate spellings as live state.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(data), &fields); err != nil {
		return Request{}, fmt.Errorf("decode enrollment fields: %w", err)
	}
	requestType := reflect.TypeFor[Request]()
	for i := range requestType.NumField() {
		name, _, _ := strings.Cut(requestType.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		if _, ok := fields[name]; ok {
			continue // the strict decoder already rejected competing spellings
		}
		for key := range fields {
			if strings.EqualFold(key, name) {
				return Request{}, fmt.Errorf("noncanonical enrollment field %q", key)
			}
		}
	}

	payloadKey := r.SubstrateSetupKeyID
	r.SubstrateSetupKeyID = setupKey
	r.CreatedAt, r.ExpiresAt = createdAt, expiresAt
	hasReferences := setupKey != "" || payloadKey != "" || r.SubstratePeerID != ""
	// Old writers did not record which resources the cleaner verified. Only
	// the archive keeps the timestamp; it cannot suppress a later cleanup.
	r.SubstrateCleanedAt = nil
	unverified := func() Status {
		if hasReferences {
			return StatusLegacyReconciliation
		}
		return StatusExpired
	}

	deviceValid := withKey && !r.CreatedAt.IsZero() && idPattern.MatchString(r.DeviceID) && keyEncoded &&
		validDevicePublicKey(r.DevicePublicKey[:]) && r.DeviceKeyFingerprint == fmt.Sprintf("%x", sha256.Sum256(r.DevicePublicKey[:])) &&
		validStoredRoles(r.RequestedRoles) && validEnrollmentTTL(r.ExpiresAt.Sub(r.CreatedAt))
	approvalValid := deviceValid && validStoredApproval(r)
	consumed := approvalValid && enrollmentTimeInRange(r.ConsumedAt, *r.ApprovedAt, r.ExpiresAt)

	// No historical schema persisted independent proof that its key or peer
	// belonged to this request. Even agreeing IDs are only audit evidence.
	if hasReferences {
		r.Status = StatusLegacyReconciliation
	}
	switch status {
	case StatusPending:
		if !deviceValid || hasReferences || r.ApprovedAt != nil || r.ApprovedBy != "" || len(r.ApprovedRoles) != 0 || r.ConsumedAt != nil || r.ActivatedAt != nil || r.RejectedAt != nil || r.RevokedAt != nil {
			r.Status = unverified()
		}
	case StatusApproved:
		if !approvalValid || hasReferences || r.ConsumedAt != nil || r.ActivatedAt != nil || r.RejectedAt != nil || r.RevokedAt != nil {
			r.Status = unverified()
		}
	case StatusProvisioning:
		// A successful redemption can legitimately precede the first key binding.
		if !consumed || r.ActivatedAt != nil || r.RejectedAt != nil || r.RevokedAt != nil {
			r.Status = unverified()
		}
	case StatusActive, "CONSUMED":
		r.Status = unverified()
	case StatusRejected, StatusExpired, StatusRevoked, StatusLegacyReconciliation:
		// Keep terminal records and prior quarantines unless their references
		// already require reconciliation above.
	default:
		return Request{}, fmt.Errorf("unknown historical enrollment status %q", status)
	}
	return r, nil
}

func validStoredRoles(roles []string) bool {
	normalized, err := normalizeRoles(roles)
	return err == nil && slices.Equal(roles, normalized) && slices.Contains(roles, "PEER")
}

func validStoredApproval(r Request) bool {
	if strings.TrimSpace(r.ApprovedBy) == "" || !enrollmentTimeInRange(r.ApprovedAt, r.CreatedAt, r.ExpiresAt) || !validStoredRoles(r.ApprovedRoles) {
		return false
	}
	for _, role := range r.ApprovedRoles {
		if !slices.Contains(r.RequestedRoles, role) {
			return false
		}
	}
	return true
}

// approvalEvidence is what Approve leaves on a request: an actor, roles that were all requested
// and approved in time. It is the migration's check of an approval without the order of the
// times, which the service does not hold: see ValidRecord.
func approvalEvidence(r Request) bool {
	if strings.TrimSpace(r.ApprovedBy) == "" || !beforeDeadline(r.ApprovedAt, r.ExpiresAt) || !validStoredRoles(r.ApprovedRoles) {
		return false
	}
	for _, role := range r.ApprovedRoles {
		if !slices.Contains(r.RequestedRoles, role) {
			return false
		}
	}
	return true
}

// beforeDeadline reports that a transition has a time, and that the time is before the request
// expired. Approve and Consume expire a request whose deadline has passed instead, so no
// approval and no redemption is ever stored at or after it.
func beforeDeadline(at *time.Time, deadline time.Time) bool {
	return at != nil && !at.IsZero() && at.Before(deadline)
}

func enrollmentTimeInRange(at *time.Time, start, end time.Time) bool {
	return at != nil && !at.IsZero() && !at.Before(start) && at.Before(end)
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
	return decodeRequestRow(id, status, payload, hash, expires, created, setupKey)
}

// decodeRequestRow is everything Get checks of a stored row, after its columns were read: the
// payload has to agree with the columns that only Create writes, a live request has to have a
// valid device key, and the token hash has to be what the column is checked to hold.
func decodeRequestRow(id string, status Status, payload string, hash any, expires, created, setupKey string) (Request, error) {
	r, keyEncoded, err := decodeStoredRequest(payload)
	if err != nil {
		return Request{}, err
	}
	if r.ID != id {
		return Request{}, fmt.Errorf("stored enrollment payload does not belong to id %q", id)
	}
	if r.Status != status {
		return Request{}, errors.New("stored enrollment status disagrees with its payload")
	}
	switch status {
	case StatusPending, StatusApproved, StatusProvisioning, StatusActive:
		if !keyEncoded || !validDevicePublicKey(r.DevicePublicKey[:]) {
			return Request{}, fmt.Errorf("%w: invalid stored Ed25519 device public key", ErrInvalidInput)
		}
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

// List returns every request of the store's database, the oldest first; two created at the same
// instant are ordered by ID. It is ReadCurrent on that database, the gate on the schema
// included: the database has to be one Init leaves alone, and an older store, whose rows do not
// mean what the current ones do, is refused with the reason. So there is no listing of a store
// that skips what the reader checks. The requests are one state of the store, and each row is
// checked exactly as Get checks it: a row that Get refuses is an error, and never a request
// left out.
func (s *SQLiteStore) List() ([]Request, error) {
	return ReadCurrent(s.db)
}

// readAll reads every request through q, in the order of List, and checks each row as Get does.
func readAll(ctx context.Context, q queryer) ([]Request, error) {
	rows, err := q.QueryContext(ctx, listSQL)
	if err != nil {
		return nil, fmt.Errorf("list enrollment requests: %w", err)
	}
	defer rows.Close()
	var out []Request
	for rows.Next() {
		var id string
		var status Status
		var payload, expires, created, setupKey string
		var hash any
		if err := rows.Scan(&id, &status, &payload, &hash, &expires, &created, &setupKey); err != nil {
			return nil, fmt.Errorf("read an enrollment request: %w", err)
		}
		r, err := decodeRequestRow(id, status, payload, hash, expires, created, setupKey)
		if err != nil {
			// The ID is quoted: it comes out of a row that was refused, and a damaged one can
			// hold anything, a line break included.
			return nil, fmt.Errorf("enrollment request %q: %w", id, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list enrollment requests: %w", err)
	}
	return out, nil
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
