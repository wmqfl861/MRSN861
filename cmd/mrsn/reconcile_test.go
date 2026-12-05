package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wmqfl861/MRSN861/internal/enrollment"
	"github.com/wmqfl861/MRSN861/internal/enrollment/enrollmenttest"
	"github.com/wmqfl861/MRSN861/internal/reconcile"
)

// agreeingStore is an enrollment database that agrees with the shipped inventory, as the
// enrollment service leaves it. Every record is written through the service, through the whole
// chain of a request: issued, approved for its roles, redeemed with the device key, bound to a
// setup key and activated. The database is closed, as it is when a command reads its file.
func agreeingStore(t *testing.T) string {
	t.Helper()
	r := enrollmenttest.InSQLite(t)
	r.Active(t, "cn-server-01")
	r.Active(t, "hk-server-02")
	r.Active(t, "hk-egress-01", "EGRESS")
	r.Active(t, "hk-egress-02", "EGRESS")
	r.Close(t)
	return r.Path()
}

// rewritten is the agreeing store with statements applied to its file by hand, as nothing the
// service does would. The copy is changed; the store it was copied from is not.
func rewritten(t *testing.T, statements ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "enrollment.db")
	before, err := os.ReadFile(agreeingStore(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, before, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	return path
}

func digest(t *testing.T, path string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}

// changePayload changes fields of one stored request in its payload alone, the way a swap
// does, and leaves the columns a swap never writes as they are. change is given the fields of
// the payload and returns what they become. The row is read back, so that a test says of it
// what is in the file.
func changePayload(t *testing.T, db *sql.DB, id string, change func(fields map[string]json.RawMessage) map[string]json.RawMessage) {
	t.Helper()
	const read = `SELECT payload_json FROM mrsn_enrollment_requests WHERE id = ?`
	var payload string
	if err := db.QueryRow(read, id).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(payload), &fields); err != nil {
		t.Fatal(err)
	}
	changed, err := json.Marshal(change(fields))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE mrsn_enrollment_requests SET payload_json = ? WHERE id = ?`, string(changed), id); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := db.QueryRow(read, id).Scan(&stored); err != nil || stored != string(changed) {
		t.Fatalf("the row does not hold what the test wrote: %q, %v", stored, err)
	}
}

// eraseApprover takes the approver out of one stored request, the way nothing the service does:
// an approval is written with its actor or not at all.
func eraseApprover(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	changePayload(t, db, id, func(fields map[string]json.RawMessage) map[string]json.RawMessage {
		if _, has := fields["approved_by"]; !has {
			t.Fatal("the record has no approver to take out")
		}
		delete(fields, "approved_by")
		return fields
	})
}

func reconcileArgs(db string) []string {
	return append(inventoryFlags, "--enrollment-db", db)
}

type reportJSON struct {
	Devices  int                 `json:"devices"`
	Active   int                 `json:"active"`
	Findings []reconcile.Finding `json:"findings"`
}

func decodeReport(t *testing.T, stdout string) reportJSON {
	t.Helper()
	var report reportJSON
	if err := json.NewDecoder(strings.NewReader(stdout)).Decode(&report); err != nil {
		t.Fatalf("stdout is not a report: %q, %v", stdout, err)
	}
	return report
}

func summarized(fs []reconcile.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, string(f.Kind)+" "+f.Device)
	}
	return out
}

// When the inventory and the enrollment records agree, the command says so and exits 0. It
// prints a report, and changes nothing in the database it read.
func TestInventoryReconcileAgrees(t *testing.T) {
	db := agreeingStore(t)
	before := digest(t, db)
	code, stdout, stderr := cli(t, append([]string{"inventory", "reconcile"}, reconcileArgs(db)...)...)
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	if report := decodeReport(t, stdout); report.Devices != 4 || report.Active != 4 || report.Findings == nil || len(report.Findings) != 0 {
		t.Errorf("want a report of four devices, four ACTIVE requests and no finding, got %+v", report)
	}
	if !strings.HasPrefix(stdout, "{\n  \"devices\": 4") || !strings.Contains(stdout, "\"findings\": []") {
		t.Errorf("the report is indented JSON with an empty list of findings: %q", stdout)
	}
	if after := digest(t, db); after != before {
		t.Error("the command changed the enrollment database")
	}
}

// When they disagree, the command prints what disagrees and exits 1: it ran, and the answer is
// that the two do not agree. The report names devices, roles and counts, and no request.
func TestInventoryReconcileReportsDisagreementsAndExitsOne(t *testing.T) {
	r := enrollmenttest.InSQLite(t)
	r.Active(t, "hk-server-02")
	r.Active(t, "hk-egress-01")       // a gateway whose EGRESS was never approved
	r.Active(t, "ghost-01", "EGRESS") // a device the inventory does not list
	records := r.All(t)
	r.Close(t)
	code, stdout, stderr := cli(t, append([]string{"inventory", "reconcile"}, reconcileArgs(r.Path())...)...)
	if code != 1 || stderr != "" {
		t.Fatalf("want exit 1 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	report := decodeReport(t, stdout)
	// cn-server-01 was never enrolled, hk-egress-02 neither; the other gateway lacks the role.
	if want := []string{"NOT_ENROLLED cn-server-01", "NOT_ENROLLED hk-egress-02", "NOT_IN_INVENTORY ghost-01", "ROLE_NOT_APPROVED hk-egress-01"}; !reflect.DeepEqual(summarized(report.Findings), want) {
		t.Errorf("findings: got %v, want %v", summarized(report.Findings), want)
	}
	if report.Devices != 4 || report.Active != 3 {
		t.Errorf("the report counts the devices of the inventory and every ACTIVE request: %+v", report)
	}
	for _, record := range records {
		for name, value := range map[string]string{
			"request ID": record.ID, "label": record.Label, "setup key": record.SubstrateSetupKeyID,
			"peer": record.SubstratePeerID, "approver": record.ApprovedBy, "fingerprint": record.DeviceKeyFingerprint,
		} {
			if value != "" && strings.Contains(stdout, value) {
				t.Errorf("the report carries the %s %q", name, value)
			}
		}
	}
}

// The command reads a store the service wrote, and nothing else. What it cannot read is an
// error and never a report: it says which database and why, prints nothing on stdout, and leaves
// the file as it found it.
func TestInventoryReconcileRefusesWhatItCannotRead(t *testing.T) {
	// The agreeing store, with what no run of the service could leave behind.
	//
	// A marker that says 3 over a request table of two columns: nothing is wrong with the
	// version, and the table answers, but no row of it could ever be a request.
	notTheRequestTable := rewritten(t,
		`DROP TABLE mrsn_enrollment_requests`,
		`CREATE TABLE mrsn_enrollment_requests (id TEXT PRIMARY KEY NOT NULL, created_at TEXT NOT NULL)`,
	)
	earlierVersion := rewritten(t, `UPDATE mrsn_enrollment_schema_version SET version = 2`)
	cases := map[string]struct {
		path    string
		wantErr string // the whole of stderr
	}{
		"a version marker over an incomplete table": {notTheRequestTable, notTheRequestTable + ": the enrollment request table is missing or is not the table the store writes\n"},
		"an earlier schema version":                 {earlierVersion, earlierVersion + ": enrollment schema version 2, and this reader reads version 3: upgrade it with the enrollment service\n"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			before := digest(t, tc.path)
			code, stdout, stderr := cli(t, append([]string{"inventory", "reconcile"}, reconcileArgs(tc.path)...)...)
			if code != 2 || stdout != "" || stderr != tc.wantErr {
				t.Errorf("want exit 2, nothing on stdout and the error, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			if after := digest(t, tc.path); after != before {
				t.Error("a refused database must be left as it was")
			}
		})
	}

	// An ACTIVE request without its approver, among three records as the service wrote them.
	// It still says ACTIVE and still approves its roles, and a plain read of the row has
	// nothing to object to. One such record is enough to refuse the whole check, and the
	// refusal names that record and no other.
	forged := enrollmenttest.InSQLite(t)
	forged.Active(t, "cn-server-01")
	its := forged.Active(t, "hk-server-02")
	forged.Active(t, "hk-egress-01", "EGRESS")
	forged.Active(t, "hk-egress-02", "EGRESS")
	eraseApprover(t, forged.Database(), its.ID)
	forged.Close(t)
	before := digest(t, forged.Path())
	code, stdout, stderr := cli(t, append([]string{"inventory", "reconcile"}, reconcileArgs(forged.Path())...)...)
	wantErr := "the enrollment database " + forged.Path() + ": the enrollment records are not all records the lifecycle could have written: " +
		"invalid enrollment input: request \"" + its.ID + `" of device "hk-server-02": approval is not evidence the service records` + "\n"
	if code != 2 || stdout != "" || stderr != wantErr {
		t.Errorf("a record the lifecycle could not have written: want exit 2, nothing on stdout and the error naming it, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if after := digest(t, forged.Path()); after != before {
		t.Error("a refused database must be left as it was")
	}

	// A database the service never initialized: the service creates the file when it opens it,
	// and never initialized this one. It is refused, and the refusal does not initialize it.
	neverInitialized := filepath.Join(t.TempDir(), "enrollment.db")
	service, err := enrollment.OpenSQLite(neverInitialized)
	if err != nil {
		t.Fatal(err)
	}
	service.Close()
	before = digest(t, neverInitialized)
	if code, stdout, stderr := cli(t, append([]string{"inventory", "reconcile"}, reconcileArgs(neverInitialized)...)...); code != 2 || stdout != "" || stderr != neverInitialized+": no enrollment schema: the database was never initialized, or it is no enrollment database\n" {
		t.Errorf("never initialized: want exit 2 and the error, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if after := digest(t, neverInitialized); after != before {
		t.Error("the command must not upgrade the database")
	}

	// A path without a database is not given one, and a directory is not a database.
	unknown := filepath.Join(t.TempDir(), "enrollment.db")
	for name, path := range map[string]string{"a database that does not exist": unknown, "a directory": t.TempDir()} {
		if code, stdout, stderr := cli(t, append([]string{"inventory", "reconcile"}, reconcileArgs(path)...)...); code != 2 || stdout != "" || !strings.HasPrefix(stderr, "open sqlite database "+path+": ") {
			t.Errorf("%s: want exit 2 and the error on the path, got exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
	if _, err := os.Stat(unknown); !os.IsNotExist(err) {
		t.Error("the command must not create the database")
	}

	// An inventory that is not valid is refused before the store is opened.
	broken := filepath.Join(t.TempDir(), "inventory.json")
	if err := os.WriteFile(broken, []byte(`{"version":1,"devices":[{"id":"d","region":"NOWHERE","roles":["PEER"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	good := agreeingStore(t)
	args := []string{"inventory", "reconcile", "--inventory", broken, "--regions", regionsFile, "--enrollment-db", good}
	if code, stdout, stderr := cli(t, args...); code != 2 || stdout != "" || stderr != `invalid inventory `+broken+`: device "d": region "NOWHERE" is not in the region registry`+"\n" {
		t.Errorf("an invalid inventory: want exit 2 and the error, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// The usage of the command, spelled out here independently of reconcile.go, so that a change
// to the wording has to be made knowingly.
const reconcileUsageText = "usage: mrsn inventory reconcile --inventory inventory.json --regions regions.json --enrollment-db enrollment.db"

func TestInventoryReconcileUsageErrors(t *testing.T) {
	reconcileUsage := reconcileUsageText
	good := agreeingStore(t)
	shipped := filepath.Join(examples, "inventory.json")
	cases := map[string]struct {
		args     []string
		wantText string
	}{
		"inventory without its subcommand": {[]string{"inventory"}, "mrsn: inventory requires reconcile\n" + usage},
		"inventory with another word":      {[]string{"inventory", "check"}, `mrsn: unknown inventory subcommand "check"` + "\n" + usage},
		"no flags":                         {[]string{"inventory", "reconcile"}, reconcileUsage},
		"without the enrollment database":  {[]string{"inventory", "reconcile", "--inventory", shipped, "--regions", regionsFile}, "mrsn inventory reconcile: --enrollment-db is required\n"},
		"without the regions":              {[]string{"inventory", "reconcile", "--inventory", shipped, "--enrollment-db", good}, "mrsn inventory reconcile: --regions is required\n"},
		"without the inventory":            {[]string{"inventory", "reconcile", "--regions", regionsFile, "--enrollment-db", good}, "mrsn inventory reconcile: --inventory is required\n"},
		"an empty database path":           {[]string{"inventory", "reconcile", "--inventory", shipped, "--regions", regionsFile, "--enrollment-db", " "}, "mrsn inventory reconcile: --enrollment-db is required\n"},
		"an unexpected argument":           {append(append([]string{"inventory", "reconcile"}, reconcileArgs(good)...), "extra"), "mrsn inventory reconcile: takes no arguments\n" + reconcileUsage},
		"an unknown flag":                  {[]string{"inventory", "reconcile", "--bogus"}, "flag provided but not defined"},
	}
	for name, tc := range cases {
		code, stdout, stderr := cli(t, tc.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tc.wantText) {
			t.Errorf("%s: want exit 2 and stderr containing %q, got exit %d, stdout %q, stderr %q", name, tc.wantText, code, stdout, stderr)
		}
	}
	for _, help := range []string{"-h", "--help"} {
		if code, stdout, stderr := cli(t, "inventory", "reconcile", help); code != 0 || stdout != reconcileUsage+"\n" || stderr != "" {
			t.Errorf("%s: want exit 0 and the usage on stdout, got exit %d, stdout %q, stderr %q", help, code, stdout, stderr)
		}
	}
}

// The token of the substrate doctor is the only credential any command reads. Reconciliation
// reads none.
func TestReconcileReadsNoCredential(t *testing.T) {
	var lookups []string
	var stdout, stderr strings.Builder
	args := append([]string{"inventory", "reconcile"}, reconcileArgs(agreeingStore(t))...)
	code := run(args, command{getenv: func(key string) string { lookups = append(lookups, key); return "" }, stdout: &stdout, stderr: &stderr})
	if code != 0 || len(lookups) != 0 {
		t.Errorf("want exit 0 and no lookup in the environment, got exit %d, lookups %v", code, lookups)
	}
}
