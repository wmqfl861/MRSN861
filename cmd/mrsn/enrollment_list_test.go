package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wmqfl861/MRSN861/internal/enrollment"
	"github.com/wmqfl861/MRSN861/internal/enrollment/enrollmenttest"
)

// aStore is an enrollment database with a request of each state a device can be in, every one
// written through the service: three devices, and for one of them a history of two requests.
func aStore(t *testing.T) *enrollmenttest.Records {
	t.Helper()
	r := enrollmenttest.InSQLite(t)
	r.Pending(t, "cn-server-01")
	r.Active(t, "hk-egress-01", "EGRESS")
	r.Expired(t, "hk-server-02")
	r.Active(t, "hk-server-02")
	r.Revoked(t, "us-server-01", "RELAY")
	return r
}

func listEnrollment(t *testing.T, args ...string) (int, []listedRequest, string) {
	t.Helper()
	code, stdout, stderr := cli(t, append([]string{"enrollment", "list"}, args...)...)
	if code != 0 {
		return code, nil, stderr
	}
	var listed []listedRequest
	if err := json.NewDecoder(strings.NewReader(stdout)).Decode(&listed); err != nil {
		t.Fatalf("stdout is not a list of requests: %q, %v", stdout, err)
	}
	return code, listed, stderr
}

func ids(rs []listedRequest) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.ID)
	}
	return out
}

// Every request of the store is listed, the oldest first, with what the owner reads to decide
// about a device. The order of the store is the order of the list.
func TestEnrollmentListPrintsEveryRequestOldestFirst(t *testing.T) {
	store := aStore(t)
	stored := store.All(t)
	store.Close(t)

	code, listed, stderr := listEnrollment(t, "--enrollment-db", store.Path())
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	var want []string
	for _, r := range stored {
		want = append(want, r.ID)
	}
	if got := ids(listed); !reflect.DeepEqual(got, want) {
		t.Errorf("the list is the store in its own order:\n got %v\nwant %v", got, want)
	}

	// A pending request, as the issue left it.
	pending := stored[0]
	if got := listed[0]; got.Device != "cn-server-01" || got.Status != enrollment.StatusPending ||
		got.Label != pending.Label || got.Region != pending.Region || got.OS != pending.OS ||
		got.Fingerprint != pending.DeviceKeyFingerprint || !reflect.DeepEqual(got.RequestedRoles, pending.RequestedRoles) ||
		len(got.ApprovedRoles) != 0 || got.ApprovedBy != "" || got.ApprovedAt != nil || got.ConsumedAt != nil || got.ActivatedAt != nil ||
		!got.CreatedAt.Equal(pending.CreatedAt) || !got.ExpiresAt.Equal(pending.ExpiresAt) || got.Evidence != "valid" {
		t.Errorf("the pending request:\n got  %+v\nwant one as the issue left it, from %+v", got, pending)
	}

	// An active one, with the whole chain of its evidence.
	active := stored[1]
	if got := listed[1]; got.Device != "hk-egress-01" || got.Status != enrollment.StatusActive ||
		!reflect.DeepEqual(got.ApprovedRoles, []string{"PEER", "EGRESS"}) || got.ApprovedBy != enrollmenttest.Actor ||
		got.ApprovedAt == nil || got.ConsumedAt == nil || got.ActivatedAt == nil ||
		got.SubstrateSetupKeyID != "setup-key-hk-egress-01" || got.SubstratePeerID != "peer-hk-egress-01" ||
		!got.ApprovedAt.Equal(*active.ApprovedAt) || !got.ConsumedAt.Equal(*active.ConsumedAt) || !got.ActivatedAt.Equal(*active.ActivatedAt) ||
		got.Evidence != "valid" {
		t.Errorf("the active request:\n got  %+v\nwant one with its whole chain, from %+v", got, active)
	}

	// One that ended, with who ended it and when.
	revoked := stored[4]
	if got := listed[4]; got.Device != "us-server-01" || got.Status != enrollment.StatusRevoked ||
		got.RevokedBy != enrollmenttest.Actor || got.RevokedAt == nil || !got.RevokedAt.Equal(*revoked.RevokedAt) || got.Evidence != "valid" {
		t.Errorf("the revoked request:\n got  %+v\nwant one with who ended it and when, from %+v", got, revoked)
	}
}

// The listing is indented JSON, an array, empty when the store is. Nothing of a secret is in it:
// the token hash is never written, and the device public key is left out, because the
// fingerprint is what the owner compares.
func TestEnrollmentListIsJSONAndCarriesNoKey(t *testing.T) {
	store := aStore(t)
	stored := store.All(t)
	store.Close(t)
	code, stdout, stderr := cli(t, "enrollment", "list", "--enrollment-db", store.Path())
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	if !strings.HasPrefix(stdout, "[\n  {\n    \"id\": ") || !strings.Contains(stdout, "\n  }\n]") {
		t.Errorf("the listing is an indented JSON array of objects: %q", stdout)
	}
	for _, r := range stored {
		if hash := fmt.Sprintf("%x", r.TokenHash); strings.Contains(stdout, hash) {
			t.Errorf("the listing carries the token hash of request %s", r.ID)
		}
	}
	if strings.Contains(stdout, "device_public_key") || strings.Contains(stdout, "token") {
		t.Errorf("the listing names neither the device public key nor a token: %q", stdout)
	}

	empty := enrollmenttest.InSQLite(t)
	empty.Close(t)
	if code, stdout, stderr := cli(t, "enrollment", "list", "--enrollment-db", empty.Path()); code != 0 || stdout != "[]\n" || stderr != "" {
		t.Errorf("an empty store: want exit 0 and an empty list, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// A request the reader refuses is listed with the reason, not left out: the listing is a view of
// what the store holds. Whether the store reconciles is for the reconciliation to say.
func TestEnrollmentListSaysWhyARequestIsNotEvidence(t *testing.T) {
	store := aStore(t)
	its := store.Active(t, "my-server-01")
	eraseApprover(t, store.Database(), its.ID)
	store.Close(t)

	code, listed, stderr := listEnrollment(t, "--enrollment-db", store.Path())
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	if len(listed) != 6 {
		t.Fatalf("want all six requests, got %d", len(listed))
	}
	for _, got := range listed {
		want := "valid"
		if got.ID == its.ID {
			want = "approval is not evidence the service records"
		}
		if got.Evidence != want {
			t.Errorf("%s of %s: evidence %q, want %q", got.ID, got.Device, got.Evidence, want)
		}
	}
}

// The owner asks for one device and gets its requests, its whole history, and nothing of any
// other device.
func TestEnrollmentListOfOneDevice(t *testing.T) {
	store := aStore(t)
	store.Close(t)
	code, listed, stderr := listEnrollment(t, "--enrollment-db", store.Path(), "--device", "hk-server-02")
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	if len(listed) != 2 || listed[0].Device != "hk-server-02" || listed[1].Device != "hk-server-02" ||
		listed[0].Status != enrollment.StatusExpired || listed[1].Status != enrollment.StatusActive {
		t.Errorf("want the two requests of hk-server-02, expired then active, oldest first: %+v", listed)
	}
	if code, listed, stderr := listEnrollment(t, "--enrollment-db", store.Path(), "--device", "no-such-device"); code != 0 || stderr != "" || listed == nil || len(listed) != 0 {
		t.Errorf("a device without a request: want exit 0 and an empty list, got exit %d, %+v, stderr %q", code, listed, stderr)
	}
}

// A list of roles is a list in the listing, also where the record has none: whoever reads the
// JSON reads one shape, for a record the lifecycle wrote and for one it did not.
func TestEnrollmentListPrintsAnEmptyListOfRolesAsAList(t *testing.T) {
	store := aStore(t)
	its := store.Active(t, "my-server-01")
	damage := its
	damage.RequestedRoles = nil
	if err := store.Store().CompareAndSwap(damage.ID, damage.Status, damage); err != nil {
		t.Fatal(err)
	}
	store.Close(t)

	code, stdout, stderr := cli(t, "enrollment", "list", "--enrollment-db", store.Path())
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	if strings.Contains(stdout, "null") {
		t.Errorf("the listing is a list or an empty list wherever it is a list, never null: %q", stdout)
	}
	_, listed, _ := listEnrollment(t, "--enrollment-db", store.Path())
	for _, got := range listed {
		if got.ID == its.ID && (got.RequestedRoles == nil || got.Evidence != "requested roles are not the ones the issue records") {
			t.Errorf("the damaged request: want an empty list of requested roles and the reason it is refused, got %+v", got)
		}
	}
}

// The command reads a store the service wrote, and nothing else. What it cannot read is an
// error and never a list: it says which database and why, prints nothing on stdout, and leaves
// the file as it found it.
func TestEnrollmentListRefusesWhatItCannotRead(t *testing.T) {
	unknown := filepath.Join(t.TempDir(), "enrollment.db")
	neverInitialized := filepath.Join(t.TempDir(), "enrollment.db")
	service, err := enrollment.OpenSQLite(neverInitialized)
	if err != nil {
		t.Fatal(err)
	}
	service.Close()
	before := digest(t, neverInitialized)

	cases := map[string]struct {
		path    string
		wantErr string
	}{
		"a database that does not exist":           {unknown, "open sqlite database " + unknown + ": "},
		"a database the service never initialized": {neverInitialized, neverInitialized + ": no enrollment schema: the database was never initialized, or it is no enrollment database\n"},
		"a directory": {t.TempDir(), "not a regular file"},
	}
	for name, tc := range cases {
		code, stdout, stderr := cli(t, "enrollment", "list", "--enrollment-db", tc.path)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tc.wantErr) {
			t.Errorf("%s: want exit 2, nothing on stdout and the error on stderr, got exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
	if _, err := os.Stat(unknown); !os.IsNotExist(err) {
		t.Error("the command must not create the database")
	}
	if after := digest(t, neverInitialized); after != before {
		t.Error("the command must not upgrade the database")
	}

	// A store it lists is left as it found it.
	store := aStore(t)
	store.Close(t)
	before = digest(t, store.Path())
	if code, _, stderr := cli(t, "enrollment", "list", "--enrollment-db", store.Path()); code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	if after := digest(t, store.Path()); after != before {
		t.Error("the command changed the enrollment database")
	}
}

// The usage of the command, spelled out here independently of enrollment_list.go, so that a
// change to the wording has to be made knowingly.
const enrollmentListUsageText = "usage: mrsn enrollment list --enrollment-db enrollment.db [--device <device ID>]"

func TestEnrollmentListUsageErrors(t *testing.T) {
	store := aStore(t)
	store.Close(t)
	cases := map[string]struct {
		args     []string
		wantText string
	}{
		"enrollment without its subcommand": {[]string{"enrollment"}, "mrsn: enrollment requires list\n" + usage},
		"enrollment with another word":      {[]string{"enrollment", "approve"}, `mrsn: unknown enrollment subcommand "approve"` + "\n" + usage},
		"no flags":                          {[]string{"enrollment", "list"}, enrollmentListUsageText},
		"without the enrollment database":   {[]string{"enrollment", "list", "--device", "d"}, "mrsn enrollment list: --enrollment-db is required\n"},
		"an empty database path":            {[]string{"enrollment", "list", "--enrollment-db", " "}, "mrsn enrollment list: --enrollment-db is required\n"},
		"a blank device":                    {[]string{"enrollment", "list", "--enrollment-db", store.Path(), "--device", " "}, "mrsn enrollment list: --device needs a device ID\n"},
		"an unexpected argument":            {[]string{"enrollment", "list", "--enrollment-db", store.Path(), "extra"}, "mrsn enrollment list: takes no arguments\n" + enrollmentListUsageText},
		"an unknown flag":                   {[]string{"enrollment", "list", "--bogus"}, "flag provided but not defined"},
	}
	for name, tc := range cases {
		code, stdout, stderr := cli(t, tc.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tc.wantText) {
			t.Errorf("%s: want exit 2 and stderr containing %q, got exit %d, stdout %q, stderr %q", name, tc.wantText, code, stdout, stderr)
		}
	}
	for _, help := range []string{"-h", "--help"} {
		if code, stdout, stderr := cli(t, "enrollment", "list", help); code != 0 || stdout != enrollmentListUsageText+"\n" || stderr != "" {
			t.Errorf("%s: want exit 0 and the usage on stdout, got exit %d, stdout %q, stderr %q", help, code, stdout, stderr)
		}
	}
}

// The token of the substrate doctor is the only credential any command reads. The listing
// reads none.
func TestEnrollmentListReadsNoCredential(t *testing.T) {
	store := aStore(t)
	store.Close(t)
	var lookups []string
	var stdout, stderr strings.Builder
	code := run([]string{"enrollment", "list", "--enrollment-db", store.Path()}, command{getenv: func(key string) string { lookups = append(lookups, key); return "" }, stdout: &stdout, stderr: &stderr})
	if code != 0 || len(lookups) != 0 {
		t.Errorf("want exit 0 and no lookup in the environment, got exit %d, lookups %v", code, lookups)
	}
}
