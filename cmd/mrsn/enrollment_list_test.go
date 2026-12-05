package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wmqfl861/MRSN861/internal/enrollment"
	"github.com/wmqfl861/MRSN861/internal/enrollment/enrollmenttest"
)

// aStore is an enrollment database with a pending, an active, an expired, a rejected and a
// revoked request, every one written through the service: five devices, and for one of them a
// history of two requests. The order is the order of the store, the oldest first.
func aStore(t *testing.T) *enrollmenttest.Records {
	t.Helper()
	r := enrollmenttest.InSQLite(t)
	r.Pending(t, "cn-server-01")
	r.Active(t, "hk-egress-01", "EGRESS")
	r.Expired(t, "hk-server-02")
	r.Active(t, "hk-server-02")
	r.Rejected(t, "us-server-01", "RELAY")
	r.Revoked(t, "my-server-01")
	return r
}

// entry is what a consumer of the listing reads. It is defined here and not taken from
// enrollment_list.go, so that a field renamed or dropped there is seen.
type entry struct {
	ID                  string     `json:"id"`
	Device              string     `json:"device"`
	Status              string     `json:"status"`
	Label               string     `json:"label"`
	Region              string     `json:"region"`
	OS                  string     `json:"os"`
	Fingerprint         string     `json:"device_key_fingerprint"`
	RequestedRoles      []string   `json:"requested_roles"`
	ApprovedRoles       []string   `json:"approved_roles"`
	CreatedAt           time.Time  `json:"created_at"`
	ExpiresAt           time.Time  `json:"expires_at"`
	ApprovedAt          *time.Time `json:"approved_at"`
	ApprovedBy          string     `json:"approved_by"`
	ConsumedAt          *time.Time `json:"consumed_at"`
	ActivatedAt         *time.Time `json:"activated_at"`
	RejectedAt          *time.Time `json:"rejected_at"`
	RejectedBy          string     `json:"rejected_by"`
	RevokedAt           *time.Time `json:"revoked_at"`
	RevokedBy           string     `json:"revoked_by"`
	SubstrateSetupKeyID string     `json:"substrate_setup_key_id"`
	SubstratePeerID     string     `json:"substrate_peer_id"`
	SubstrateCleanedAt  *time.Time `json:"substrate_cleaned_at"`
	Evidence            string     `json:"evidence"`
}

// fieldsOfTheListing is every field the listing promises. No other is allowed in it.
var fieldsOfTheListing = map[string]bool{
	"id": true, "device": true, "status": true, "label": true, "region": true, "os": true,
	"device_key_fingerprint": true, "requested_roles": true, "approved_roles": true,
	"created_at": true, "expires_at": true,
	"approved_at": true, "approved_by": true, "consumed_at": true, "activated_at": true,
	"rejected_at": true, "rejected_by": true, "revoked_at": true, "revoked_by": true,
	"substrate_setup_key_id": true, "substrate_peer_id": true, "substrate_cleaned_at": true,
	"evidence": true,
}

// listEnrollment runs the command and reads its stdout as a consumer of the listing does. The
// whole of stdout has to be the one document: a second list after the first is not read.
func listEnrollment(t *testing.T, args ...string) (int, string, []entry, string) {
	t.Helper()
	code, stdout, stderr := cli(t, append([]string{"enrollment", "list"}, args...)...)
	if code != 0 {
		return code, stdout, nil, stderr
	}
	var listing []entry
	if err := json.Unmarshal([]byte(stdout), &listing); err != nil {
		t.Fatalf("stdout is not one list of requests: %q, %v", stdout, err)
	}
	return code, stdout, listing, stderr
}

// expectedEntry is what the listing must print for a record the lifecycle wrote, worked out
// here from the record and taken from nowhere in the command. Every field of the listing has
// to come out of the record it belongs to, so that a value cannot be printed under another
// name.
func expectedEntry(r enrollment.Request) entry {
	return entry{
		ID: r.ID, Device: r.DeviceID, Status: string(r.Status), Label: r.Label, Region: r.Region, OS: r.OS,
		Fingerprint: r.DeviceKeyFingerprint, RequestedRoles: r.RequestedRoles, ApprovedRoles: r.ApprovedRoles,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
		ApprovedAt: r.ApprovedAt, ApprovedBy: r.ApprovedBy, ConsumedAt: r.ConsumedAt, ActivatedAt: r.ActivatedAt,
		RejectedAt: r.RejectedAt, RejectedBy: r.RejectedBy, RevokedAt: r.RevokedAt, RevokedBy: r.RevokedBy,
		SubstrateSetupKeyID: r.SubstrateSetupKeyID, SubstratePeerID: r.SubstratePeerID, SubstrateCleanedAt: r.SubstrateCleanedAt,
		Evidence: "valid",
	}
}

// sameEntry says whether two entries print the same: compared as JSON, a time that is the same
// instant is the same time.
func sameEntry(a, b entry) bool {
	return bytes.Equal(shown(a), shown(b))
}

func shown(e entry) []byte {
	b, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	return b
}

// one is the entry of the listing for the request with that ID. It fails the test unless there
// is exactly one: an entry that vanished, or one that a duplicate stands in for, is not a pass.
func one(t *testing.T, listing []entry, id string) entry {
	t.Helper()
	var found []entry
	for _, got := range listing {
		if got.ID == id {
			found = append(found, got)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want exactly one entry for request %s, got %d in a listing of %d", id, len(found), len(listing))
	}
	return found[0]
}

func ids(es []entry) []string {
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.ID)
	}
	return out
}

func idsOf(requests []enrollment.Request) []string {
	out := make([]string, 0, len(requests))
	for _, r := range requests {
		out = append(out, r.ID)
	}
	return out
}

// Every request of the store is listed, the oldest first, with what the owner reads about a
// device. The order of the store is the order of the list.
func TestEnrollmentListPrintsEveryRequestOldestFirst(t *testing.T) {
	store := aStore(t)
	// A cleanup that succeeded leaves its time on a request that ended.
	revoked := store.All(t)[5]
	cleaned := *revoked.RevokedAt
	revoked.SubstrateCleanedAt = &cleaned
	if err := store.Store().CompareAndSwap(revoked.ID, revoked.Status, revoked); err != nil {
		t.Fatal(err)
	}
	stored := store.All(t)
	store.Close(t)

	code, _, listing, stderr := listEnrollment(t, "--enrollment-db", store.Path())
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	if got, want := ids(listing), idsOf(stored); !reflect.DeepEqual(got, want) {
		t.Fatalf("the list is the store in its own order:\n got %v\nwant %v", got, want)
	}
	// Every field of every entry is the field of its record, the one that was cleaned up after
	// included.
	for i, r := range stored {
		if !sameEntry(listing[i], expectedEntry(r)) {
			t.Errorf("entry %d is not request %s as the store holds it:\n got  %s\nwant %s", i, r.ID, shown(listing[i]), shown(expectedEntry(r)))
		}
	}

	// A pending request, as the issue left it.
	pending := stored[0]
	if got := listing[0]; got.Device != "cn-server-01" || got.Status != "PENDING" ||
		got.Label != pending.Label || got.Region != pending.Region || got.OS != pending.OS ||
		got.Fingerprint != pending.DeviceKeyFingerprint || !reflect.DeepEqual(got.RequestedRoles, pending.RequestedRoles) ||
		len(got.ApprovedRoles) != 0 || got.ApprovedBy != "" || got.ApprovedAt != nil || got.ConsumedAt != nil || got.ActivatedAt != nil ||
		!got.CreatedAt.Equal(pending.CreatedAt) || !got.ExpiresAt.Equal(pending.ExpiresAt) || got.Evidence != "valid" {
		t.Errorf("the pending request:\n got  %+v\nwant one as the issue left it, from %+v", got, pending)
	}

	// An active one, with the whole chain of its evidence.
	active := stored[1]
	if got := listing[1]; got.Device != "hk-egress-01" || got.Status != "ACTIVE" ||
		!reflect.DeepEqual(got.ApprovedRoles, []string{"PEER", "EGRESS"}) || got.ApprovedBy != enrollmenttest.Actor ||
		got.ApprovedAt == nil || got.ConsumedAt == nil || got.ActivatedAt == nil ||
		got.SubstrateSetupKeyID != "setup-key-hk-egress-01" || got.SubstratePeerID != "peer-hk-egress-01" ||
		!got.ApprovedAt.Equal(*active.ApprovedAt) || !got.ConsumedAt.Equal(*active.ConsumedAt) || !got.ActivatedAt.Equal(*active.ActivatedAt) ||
		got.Evidence != "valid" {
		t.Errorf("the active request:\n got  %+v\nwant one with its whole chain, from %+v", got, active)
	}

	// One the owner refused, with who refused it and when.
	rejected := stored[4]
	if got := listing[4]; got.Device != "us-server-01" || got.Status != "REJECTED" ||
		got.RejectedBy != enrollmenttest.Actor || got.RejectedAt == nil || !got.RejectedAt.Equal(*rejected.RejectedAt) || got.Evidence != "valid" {
		t.Errorf("the rejected request:\n got  %+v\nwant one with who refused it and when, from %+v", got, rejected)
	}

	// One that was revoked and cleaned up after, with all three times on record.
	if got := listing[5]; got.Device != "my-server-01" || got.Status != "REVOKED" || got.RevokedBy != enrollmenttest.Actor ||
		got.RevokedAt == nil || !got.RevokedAt.Equal(*revoked.RevokedAt) ||
		got.SubstrateCleanedAt == nil || !got.SubstrateCleanedAt.Equal(cleaned) || got.Evidence != "valid" {
		t.Errorf("the revoked request:\n got  %+v\nwant one with the revocation and the cleanup on record, from %+v", got, revoked)
	}
}

// The listing is indented JSON, an array, empty when the store is. Its fields are the ones it
// promises and no other. Nothing of a secret is in it: the token hash and the device key are
// 32 bytes each, a byte array is the one thing in the store that would print as numbers, and
// the listing has no number in it.
func TestEnrollmentListIsJSONAndCarriesNothingOfASecret(t *testing.T) {
	store := aStore(t)
	stored := store.All(t)
	store.Close(t)
	code, stdout, stderr := cli(t, "enrollment", "list", "--enrollment-db", store.Path())
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	if !strings.HasPrefix(stdout, "[\n  {\n    \"id\": ") || !strings.HasSuffix(stdout, "\n  }\n]\n") {
		t.Errorf("the listing is an indented JSON array of objects: %q", stdout)
	}

	// Read back without a type taken from the command, and whole: a second document after the
	// first would not be read.
	var document any
	if err := json.Unmarshal([]byte(stdout), &document); err != nil {
		t.Fatalf("the listing is JSON: %v", err)
	}
	entries, ok := document.([]any)
	if !ok || len(entries) != len(stored) {
		t.Fatalf("want an array of %d entries, got %T", len(stored), document)
	}
	for _, e := range entries {
		fields, ok := e.(map[string]any)
		if !ok {
			t.Fatalf("an entry is an object, got %T", e)
		}
		for name := range fields {
			if !fieldsOfTheListing[name] {
				t.Errorf("a field the listing does not promise: %q", name)
			}
			if strings.Contains(strings.ToLower(name), "token") {
				t.Errorf("a field named after a token: %q", name)
			}
		}
		for _, required := range []string{"id", "device", "status", "label", "region", "os", "device_key_fingerprint", "requested_roles", "created_at", "expires_at", "evidence"} {
			if _, has := fields[required]; !has {
				t.Errorf("an entry has no %q", required)
			}
		}
	}
	if number := firstNumber(document); number != nil {
		t.Errorf("the listing carries a number, %v", number)
	}
	for _, r := range stored {
		for name, bytes := range map[string][32]byte{"the token hash": r.TokenHash, "the device key": r.DevicePublicKey} {
			for _, spelling := range []string{
				fmt.Sprintf("%x", bytes), fmt.Sprintf("%X", bytes), base64.StdEncoding.EncodeToString(bytes[:]),
			} {
				if strings.Contains(stdout, spelling) {
					t.Errorf("the listing carries %s of request %s", name, r.ID)
				}
			}
		}
	}

	empty := enrollmenttest.InSQLite(t)
	empty.Close(t)
	if code, stdout, stderr := cli(t, "enrollment", "list", "--enrollment-db", empty.Path()); code != 0 || stdout != "[]\n" || stderr != "" {
		t.Errorf("an empty store: want exit 0 and an empty list, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// firstNumber is the first number anywhere in what JSON was read back into, or nil.
func firstNumber(v any) any {
	switch v := v.(type) {
	case float64:
		return v
	case []any:
		for _, e := range v {
			if n := firstNumber(e); n != nil {
				return n
			}
		}
	case map[string]any:
		for _, e := range v {
			if n := firstNumber(e); n != nil {
				return n
			}
		}
	}
	return nil
}

// A request the reader refuses is listed with the reason, not left out: the listing is a view
// of what the store holds. Whether the store reconciles is for the reconciliation to say.
func TestEnrollmentListSaysWhyARequestIsNotEvidence(t *testing.T) {
	store := aStore(t)
	its := store.Active(t, "bad-server-01")
	eraseApprover(t, store.Database(), its.ID)
	store.Close(t)

	code, _, listing, stderr := listEnrollment(t, "--enrollment-db", store.Path())
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	if len(listing) != 7 {
		t.Fatalf("want all seven requests, got %d", len(listing))
	}
	if got := one(t, listing, its.ID); got.Evidence != "approval is not evidence the service records" {
		t.Errorf("the refused request must say why: %+v", got)
	}
	for _, other := range listing {
		if other.ID != its.ID && other.Evidence != "valid" {
			t.Errorf("%s of %s: evidence %q, want valid", other.ID, other.Device, other.Evidence)
		}
	}
}

// The owner asks for one device and gets its requests, its whole history, and nothing of any
// other device.
func TestEnrollmentListOfOneDevice(t *testing.T) {
	store := aStore(t)
	store.Close(t)
	code, _, listing, stderr := listEnrollment(t, "--enrollment-db", store.Path(), "--device", "hk-server-02")
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	if len(listing) != 2 || listing[0].Device != "hk-server-02" || listing[1].Device != "hk-server-02" ||
		listing[0].Status != "EXPIRED" || listing[1].Status != "ACTIVE" {
		t.Errorf("want the two requests of hk-server-02, expired then active, oldest first: %+v", listing)
	}
	if code, _, listing, stderr := listEnrollment(t, "--enrollment-db", store.Path(), "--device", "no-such-device"); code != 0 || stderr != "" || listing == nil || len(listing) != 0 {
		t.Errorf("a device without a request: want exit 0 and an empty list, got exit %d, %+v, stderr %q", code, listing, stderr)
	}
}

// The label, the region and the OS are what the device said when it asked to enroll, and a
// device is not trusted. JSON escapes the control characters of ASCII. A DEL, a control of the
// upper range or a bidirectional override it leaves as it is, and in a terminal or a log viewer
// that honours them the description the owner reads would not be the one the store holds, in a
// listing read to decide about that very device. Every character that would not print is
// written as an escape. Read back, the text is what the store holds.
func TestEnrollmentListEscapesWhatWouldNotPrint(t *testing.T) {
	store := aStore(t)
	its := store.Pending(t, "bad-server-01")
	const (
		del  = "\x7f"
		c1   = "\u009b"
		rlo  = "\u202e" // right-to-left override
		rlm  = "\u200f" // right-to-left mark
		nbsp = "\u00a0"
		zwj  = "\u200d"
		soft = "\u00ad"
		esc  = "\x1b"
	)
	text := "a" + del + rlo + "b" + rlm + zwj + nbsp + soft + c1 + esc + "[0m" + "\nnext line"
	said, err := json.Marshal(text)
	if err != nil {
		t.Fatal(err)
	}
	changePayload(t, store.Database(), its.ID, func(fields map[string]json.RawMessage) map[string]json.RawMessage {
		fields["label"], fields["region"], fields["os"] = said, said, said
		return fields
	})
	store.Close(t)

	code, stdout, listing, stderr := listEnrollment(t, "--enrollment-db", store.Path())
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	for name, char := range map[string]string{"DEL": del, "a C1 control": c1, "a right-to-left override": rlo, "a right-to-left mark": rlm, "a no-break space": nbsp, "a zero-width joiner": zwj, "a soft hyphen": soft, "ESC": esc} {
		if strings.Contains(stdout, char) {
			t.Errorf("the listing carries %s as it is", name)
		}
	}
	if strings.Contains(stdout, "\nnext line") {
		t.Errorf("a line break of the label is a line of the listing")
	}
	got := one(t, listing, its.ID)
	if got.Label != text || got.Region != text || got.OS != text || got.Evidence != "valid" {
		t.Errorf("read back, the entry says what the store holds:\n got  %+v\nwant label, region and OS %q", got, text)
	}
}

// The escaping changes one thing in what encoding/json wrote: a character that would not print
// becomes an escape. What the encoder escaped stays as it escaped it, the text of an escape
// that a string holds as six characters stays that text, and read back every string is what it
// was. Text that prints, in any alphabet and with its combining marks, is not touched: it is
// left as the encoder wrote it, byte for byte.
func TestWhatWouldNotPrintIsEscapedAndNothingElseChanges(t *testing.T) {
	prints := []string{
		"plain text, 中文, \U0001F600 and e\u0301",
		"\"quoted\", a backslash \\ and <>&",
		`the text \u202e as a string holds it`,
	}
	for _, value := range prints {
		encoded, err := json.Marshal(map[string]string{"label": value})
		if err != nil {
			t.Fatal(err)
		}
		if out := escapeWhatWouldNotPrint(encoded); !bytes.Equal(out, encoded) {
			t.Errorf("%q that prints: want it as the encoder wrote it, got %q from %q", value, out, encoded)
		}
	}
	values := append([]string{}, prints...)
	values = append(values,
		"\x7f DEL, \u009b C1, \u202e RLO, \u200f RLM, \u2060 a word joiner, \ufeff a BOM, \u00a0 a no-break space",
		"\U000E0001 a tag character",
		"\u0378 unassigned, \ue000 for private use",
	)
	for _, value := range values {
		encoded, err := json.Marshal(map[string]string{"label": value})
		if err != nil {
			t.Fatal(err)
		}
		out := escapeWhatWouldNotPrint(encoded)
		var back map[string]string
		if err := json.Unmarshal(out, &back); err != nil || back["label"] != value {
			t.Errorf("%q: read back %q, %v", value, back["label"], err)
		}
		for _, r := range string(out) {
			if !strconv.IsPrint(r) {
				t.Errorf("%q: %U is left as it is in %q", value, r, out)
			}
		}
		// Escaping what is already escaped changes nothing.
		if again := escapeWhatWouldNotPrint(out); !bytes.Equal(again, out) {
			t.Errorf("%q: a second pass changes the output:\n once %q\n twice %q", value, out, again)
		}
	}
	// Escapes the encoder wrote are not escaped again.
	const written = `{"a":"x","b":"\u003cy","c":"line\nbreak","d":"\\"}`
	if got := string(escapeWhatWouldNotPrint([]byte(written))); got != written {
		t.Errorf("JSON without a character that would not print:\n got %q\nwant %q", got, written)
	}
}

// A damaged record can carry a time with an offset of 24 hours. JSON reads such a time, and
// refuses to write it back. The listing is for looking at damaged records: the time is printed
// as text, and the rest of the store is listed with it.
func TestEnrollmentListPrintsATimeNoClockUses(t *testing.T) {
	store := aStore(t)
	its := store.Active(t, "bad-server-01")
	changePayload(t, store.Database(), its.ID, func(fields map[string]json.RawMessage) map[string]json.RawMessage {
		fields["approved_at"] = json.RawMessage(`"2026-12-05T09:00:00+24:00"`)
		return fields
	})
	// The store as it holds the record: what the command reads, before the command reads it.
	stored := store.All(t)
	store.Close(t)

	// Read as it is printed. The helper that reads it with the listing's type would stop at a
	// time that is written as text.
	code, stdout, stderr := cli(t, "enrollment", "list", "--enrollment-db", store.Path())
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	var document []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &document); err != nil {
		t.Fatalf("the listing is one JSON document: %v", err)
	}
	// Every request is there, once, in the order of the store: the damaged one has not taken
	// another with it, and does not stand twice.
	var printed []string
	var approved string
	for _, fields := range document {
		var id string
		if err := json.Unmarshal(fields["id"], &id); err != nil {
			t.Fatal(err)
		}
		printed = append(printed, id)
		if id == its.ID {
			if err := json.Unmarshal(fields["approved_at"], &approved); err != nil {
				t.Fatalf("the approval time of the request: %v", err)
			}
		}
	}
	if !reflect.DeepEqual(printed, idsOf(stored)) {
		t.Errorf("every request, once, in the order of the store:\n got %v\nwant %v", printed, idsOf(stored))
	}
	// The time is printed as Go prints it, whole.
	if want := stored[len(stored)-1].ApprovedAt.String(); approved != want {
		t.Errorf("the approval time is printed as text that shows the offset:\n got %q\nwant %q", approved, want)
	}
}

// A list of roles is a list in the listing, also where the record has none: whoever reads the
// JSON reads one shape, for a record the lifecycle wrote and for one it did not.
func TestEnrollmentListPrintsAnEmptyListOfRolesAsAList(t *testing.T) {
	store := aStore(t)
	its := store.Active(t, "bad-server-01")
	damage := its
	damage.RequestedRoles = nil
	if err := store.Store().CompareAndSwap(damage.ID, damage.Status, damage); err != nil {
		t.Fatal(err)
	}
	store.Close(t)

	code, stdout, listing, stderr := listEnrollment(t, "--enrollment-db", store.Path())
	if code != 0 || stderr != "" {
		t.Fatalf("want exit 0 and nothing on stderr, got exit %d, stderr %q", code, stderr)
	}
	if strings.Contains(stdout, "null") {
		t.Errorf("the listing is a list or an empty list wherever it is a list, never null: %q", stdout)
	}
	got := one(t, listing, its.ID)
	if got.RequestedRoles == nil || len(got.RequestedRoles) != 0 {
		t.Errorf("the damaged request: want an empty list of requested roles, got %+v", got.RequestedRoles)
	}
	if got.Evidence != "requested roles are not the ones the issue records" {
		t.Errorf("the damaged request: want the reason it is refused, got %q", got.Evidence)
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
		// An empty value passed as one word is not a device that was left out.
		"an empty device":        {[]string{"enrollment", "list", "--enrollment-db=" + store.Path(), "--device="}, "mrsn enrollment list: --device needs a device ID\n"},
		"an unexpected argument": {[]string{"enrollment", "list", "--enrollment-db", store.Path(), "extra"}, "mrsn enrollment list: takes no arguments\n" + enrollmentListUsageText},
		"an unknown flag":        {[]string{"enrollment", "list", "--bogus"}, "flag provided but not defined"},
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
