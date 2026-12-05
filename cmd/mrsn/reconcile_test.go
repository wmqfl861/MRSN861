package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wmqfl861/MRSN861/internal/enrollment"
	"github.com/wmqfl861/MRSN861/internal/reconcile"
)

var issued = time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)

// active is an enrollment record as the service writes it: the device's key is bound to the
// request, the token had a day, and the owner approved the roles the device redeemed it with;
// PEER is always among them.
func active(t *testing.T, id, device string, roles ...string) enrollment.Request {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := enrollment.Request{
		ID: id, DeviceID: device, Status: enrollment.StatusActive,
		RequestedRoles: append([]string{"PEER"}, roles...), ApprovedRoles: append([]string{"PEER"}, roles...),
		CreatedAt: issued, ExpiresAt: issued.Add(time.Hour),
		TokenHash: sha256.Sum256([]byte("token-" + id)),
	}
	copy(r.DevicePublicKey[:], public)
	fingerprint := sha256.Sum256(public)
	r.DeviceKeyFingerprint = hex.EncodeToString(fingerprint[:])
	return r
}

// agreeingRecords are the records that agree with the shipped inventory: four devices, and the
// two gateways with the EGRESS role the inventory gives them.
func agreeingRecords(t *testing.T) []enrollment.Request {
	t.Helper()
	return []enrollment.Request{
		active(t, "r1", "cn-server-01"),
		active(t, "r2", "hk-server-02"),
		active(t, "r3", "hk-egress-01", "EGRESS"),
		active(t, "r4", "hk-egress-02", "EGRESS"),
	}
}

// enrollmentDB is an enrollment database as the enrollment service leaves it: initialized to the
// current schema, with the records given, and closed.
func enrollmentDB(t *testing.T, records ...enrollment.Request) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "enrollment.db")
	db, err := enrollment.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	store, err := enrollment.NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	for i, r := range records {
		r.CreatedAt = issued.Add(time.Duration(i) * time.Minute)
		if err := store.Create(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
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
	db := enrollmentDB(t, agreeingRecords(t)...)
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
// that the two do not agree.
func TestInventoryReconcileReportsDisagreementsAndExitsOne(t *testing.T) {
	db := enrollmentDB(t,
		active(t, "r2", "hk-server-02"),
		active(t, "r3", "hk-egress-01"), // a gateway whose EGRESS was never approved
		active(t, "r9", "ghost-01", "EGRESS"),
	)
	code, stdout, stderr := cli(t, append([]string{"inventory", "reconcile"}, reconcileArgs(db)...)...)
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
}

// The command reads the store and nothing else. It refuses a database it would have to create
// or upgrade, and an input it cannot read, and it says which one and why.
func TestInventoryReconcileRefusesWhatItMustNotRead(t *testing.T) {
	neverInitialized := filepath.Join(t.TempDir(), "enrollment.db")
	// The service creates the file when it opens it; it never initialized this one.
	db, err := enrollment.OpenSQLite(neverInitialized)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	before := digest(t, neverInitialized)
	unknown := filepath.Join(t.TempDir(), "unknown.db")

	cases := map[string]struct {
		path    string
		wantErr string
	}{
		"a database that does not exist":           {unknown, "open sqlite database " + unknown + ": "},
		"a database the service never initialized": {neverInitialized, "the enrollment database " + neverInitialized + " is at schema version 0, and this command reads version 3: upgrade it with the enrollment service"},
		"a directory": {t.TempDir(), "not a regular file"},
	}
	for name, tc := range cases {
		code, stdout, stderr := cli(t, append([]string{"inventory", "reconcile"}, reconcileArgs(tc.path)...)...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tc.wantErr) {
			t.Errorf("%s: want exit 2 and one error, got exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
	if _, err := os.Stat(unknown); !os.IsNotExist(err) {
		t.Error("the command must not create the database")
	}
	if after := digest(t, neverInitialized); after != before {
		t.Error("the command must not upgrade the database")
	}

	// An inventory that is not valid is refused before the store is opened.
	broken := filepath.Join(t.TempDir(), "inventory.json")
	if err := os.WriteFile(broken, []byte(`{"version":1,"devices":[{"id":"d","region":"NOWHERE","roles":["PEER"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	good := enrollmentDB(t, agreeingRecords(t)...)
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
	good := enrollmentDB(t, agreeingRecords(t)...)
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
	if code, stdout, stderr := cli(t, "inventory", "reconcile", "-h"); code != 0 || stdout != reconcileUsage+"\n" || stderr != "" {
		t.Errorf("help: want exit 0 and the usage on stdout, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// The token of the substrate doctor is the only credential any command reads. Reconciliation
// reads none.
func TestReconcileReadsNoCredential(t *testing.T) {
	var lookups []string
	var stdout, stderr strings.Builder
	args := append([]string{"inventory", "reconcile"}, reconcileArgs(enrollmentDB(t, agreeingRecords(t)...))...)
	code := run(args, command{getenv: func(key string) string { lookups = append(lookups, key); return "" }, stdout: &stdout, stderr: &stderr})
	if code != 0 || len(lookups) != 0 {
		t.Errorf("want exit 0 and no lookup in the environment, got exit %d, lookups %v", code, lookups)
	}
}
