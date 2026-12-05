package reconcile

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wmqfl861/MRSN861/internal/enrollment"
	"github.com/wmqfl861/MRSN861/internal/inventory"
	"github.com/wmqfl861/MRSN861/internal/regions"
)

const fleet = `{
  "version": 1,
  "groups": ["servers"],
  "devices": [
    {"id": "gw-01", "region": "HK", "roles": ["PEER", "EGRESS"], "egress": {"enabled": true}},
    {"id": "relay-01", "region": "HK", "roles": ["PEER", "RELAY"]},
    {"id": "srv-01", "region": "HK", "groups": ["servers"], "roles": ["PEER"]}
  ],
  "egress_grants": [{"source": "srv-01", "gateway": "gw-01"}]
}`

var issued = time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)

func testInventory(t *testing.T) *inventory.Inventory {
	t.Helper()
	b, err := os.ReadFile("../../configs/regions.json")
	if err != nil {
		t.Fatal(err)
	}
	registry, err := regions.Load(b)
	if err != nil {
		t.Fatal(err)
	}
	f, err := inventory.Parse([]byte(fleet))
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New(f, registry)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// request is an enrollment record as the store keeps it. Without a status it is ACTIVE.
func request(id, device string, roles []string, status ...enrollment.Status) enrollment.Request {
	st := enrollment.StatusActive
	if len(status) > 0 {
		st = status[0]
	}
	return enrollment.Request{ID: id, DeviceID: device, Status: st, ApprovedRoles: roles, RequestedRoles: roles, CreatedAt: issued}
}

// storeWith keeps the records, created in the order given, so that the last one is the latest.
func storeWith(t *testing.T, requests ...enrollment.Request) *enrollment.MemoryStore {
	t.Helper()
	store := enrollment.NewMemoryStore()
	for i, r := range requests {
		r.CreatedAt = issued.Add(time.Duration(i) * time.Minute)
		if err := store.Create(r); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

func check(t *testing.T, store enrollment.Lister) Report {
	t.Helper()
	report, err := Check(testInventory(t), store)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return report
}

func summarized(fs []Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, string(f.Kind)+" "+f.Device)
	}
	return out
}

// Every device of the inventory has one ACTIVE request whose approved roles are the roles the
// inventory gives it. An earlier request that ended does not matter: the ACTIVE one is the
// evidence, whichever way the roles were listed.
func TestAgreement(t *testing.T) {
	store := storeWith(t,
		request("r1", "srv-01", []string{"PEER"}),
		request("r2", "gw-01", []string{"EGRESS", "PEER"}),
		request("r3", "relay-01", []string{"PEER", "RELAY"}, enrollment.StatusExpired),
		request("r4", "relay-01", []string{"PEER", "RELAY"}),
	)
	report := check(t, store)
	if !report.Agree() || report.Findings == nil {
		t.Fatalf("want agreement, got %+v", report)
	}
	if report.Devices != 3 || report.Active != 3 {
		t.Errorf("the report counts the devices of the inventory and the ACTIVE requests: %+v", report)
	}
	// The report says what disagreed and carries no enrollment record: no token hash, no key.
	// With nothing to report the findings are an empty list, not null.
	encoded, err := json.Marshal(report)
	if err != nil || !strings.Contains(string(encoded), `"findings":[]`) {
		t.Errorf("a report that agrees encodes an empty list of findings: %s, %v", encoded, err)
	}
	if strings.Contains(string(encoded), "token") || strings.Contains(string(encoded), "device_public_key") {
		t.Errorf("the report must not carry enrollment records: %s", encoded)
	}
}

// A device the inventory gives roles to is authorized by its ACTIVE request only. A request
// that is pending, provisioning or ended authorizes nothing, and neither does a record in the
// migration quarantine, which is audit data.
func TestADeviceWithoutAnActiveRequest(t *testing.T) {
	cases := map[string]struct {
		requests []enrollment.Request
		kind     Kind
		wantText string
	}{
		"never enrolled":             {nil, NotEnrolled, "the enrollment store has no request for it"},
		"pending":                    {[]enrollment.Request{request("r1", "srv-01", []string{"PEER"}, enrollment.StatusPending)}, NotActive, "the latest one is PENDING"},
		"approved, but not redeemed": {[]enrollment.Request{request("r1", "srv-01", []string{"PEER"}, enrollment.StatusApproved)}, NotActive, "the latest one is APPROVED"},
		"provisioning":               {[]enrollment.Request{request("r1", "srv-01", []string{"PEER"}, enrollment.StatusProvisioning)}, NotActive, "the latest one is PROVISIONING"},
		"revoked":                    {[]enrollment.Request{request("r1", "srv-01", []string{"PEER"}, enrollment.StatusRevoked)}, NotActive, "the latest one is REVOKED"},
		"rejected":                   {[]enrollment.Request{request("r1", "srv-01", []string{"PEER"}, enrollment.StatusRejected)}, NotActive, "the latest one is REJECTED"},
		"expired":                    {[]enrollment.Request{request("r1", "srv-01", []string{"PEER"}, enrollment.StatusExpired)}, NotActive, "the latest one is EXPIRED"},
		"the latest of two ended requests is named": {[]enrollment.Request{
			request("r1", "srv-01", []string{"PEER"}, enrollment.StatusExpired),
			request("r2", "srv-01", []string{"PEER"}, enrollment.StatusRevoked),
		}, NotActive, "the latest one is REVOKED"},
		"quarantined by the migration": {[]enrollment.Request{request("r1", "srv-01", []string{"PEER"}, enrollment.StatusLegacyReconciliation)}, NotActive, "the latest one is LEGACY_RECONCILIATION"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			fs := check(t, storeWith(t, tc.requests...)).Findings
			// The other two devices were never enrolled.
			if got, want := summarized(fs), []string{"NOT_ACTIVE srv-01", "NOT_ENROLLED gw-01", "NOT_ENROLLED relay-01"}; tc.kind == NotActive && !reflect.DeepEqual(got, want) {
				t.Fatalf("findings: got %v, want %v", got, want)
			}
			if got, want := summarized(fs), []string{"NOT_ENROLLED gw-01", "NOT_ENROLLED relay-01", "NOT_ENROLLED srv-01"}; tc.kind == NotEnrolled && !reflect.DeepEqual(got, want) {
				t.Fatalf("findings: got %v, want %v", got, want)
			}
			for _, f := range fs {
				if f.Device != "srv-01" {
					continue
				}
				if f.Kind != tc.kind || !strings.HasPrefix(f.Message, "the inventory gives it PEER, and ") || !strings.HasSuffix(f.Message, tc.wantText) {
					t.Errorf("want %s saying %q, got %+v", tc.kind, tc.wantText, f)
				}
			}
		})
	}
}

// The roles have to agree in both directions. A role the inventory gives and the owner never
// approved is a role without approval; a role the owner approved and the inventory does not
// give is a role held beyond the desired state.
func TestRolesThatDisagree(t *testing.T) {
	fs := check(t, storeWith(t,
		request("r1", "srv-01", []string{"PEER", "RELAY", "EGRESS"}), // approved more than the inventory gives
		request("r2", "gw-01", []string{"PEER"}),                     // a gateway whose EGRESS was never approved
		request("r3", "relay-01", []string{"PEER", "ROUTING_PEER"}),  // one role missing, one extra
	)).Findings
	want := []Finding{
		{RoleNotApproved, "gw-01", "the inventory gives it EGRESS, and the ACTIVE request r2 approved PEER"},
		{RoleNotApproved, "relay-01", "the inventory gives it RELAY, and the ACTIVE request r3 approved PEER, ROUTING_PEER"},
		{RoleNotGiven, "relay-01", "the ACTIVE request r3 approved ROUTING_PEER for it, and the inventory does not give it that role"},
		{RoleNotGiven, "srv-01", "the ACTIVE request r1 approved EGRESS for it, and the inventory does not give it that role"},
		{RoleNotGiven, "srv-01", "the ACTIVE request r1 approved RELAY for it, and the inventory does not give it that role"},
	}
	if !reflect.DeepEqual(fs, want) {
		t.Errorf("findings:\n got %+v\nwant %+v", fs, want)
	}
}

// Two ACTIVE requests for one device leave open which of them is the device. That is reported,
// and the roles are not compared against either.
func TestSeveralActiveRequestsForOneDevice(t *testing.T) {
	fs := check(t, storeWith(t,
		request("r1", "srv-01", []string{"PEER"}),
		request("r2", "srv-01", []string{"PEER", "EGRESS"}),
	)).Findings
	// The other two devices were never enrolled; for srv-01 only the count is reported.
	if got, want := summarized(fs), []string{"NOT_ENROLLED gw-01", "NOT_ENROLLED relay-01", "SEVERAL_ACTIVE srv-01"}; !reflect.DeepEqual(got, want) {
		t.Errorf("findings: got %v, want %v", got, want)
	}
	for _, f := range fs {
		if f.Kind == SeveralActive && f.Message != "ACTIVE requests for it: 2; which one is the device cannot be told" {
			t.Errorf("the message counts the requests: %q", f.Message)
		}
	}
}

// A device that is ACTIVE on the substrate and that the inventory does not list holds access
// the desired state does not describe. It is reported once, however many requests are ACTIVE.
// A device whose requests all ended holds nothing, and is not reported.
func TestAnActiveDeviceTheInventoryDoesNotList(t *testing.T) {
	report := check(t, storeWith(t,
		request("r1", "srv-01", []string{"PEER"}),
		request("r2", "gw-01", []string{"PEER", "EGRESS"}),
		request("r3", "relay-01", []string{"PEER", "RELAY"}),
		request("r9", "ghost-01", []string{"PEER"}),
		request("r10", "ghost-01", []string{"PEER"}),
		request("r11", "ghost-02", []string{"PEER"}, enrollment.StatusRevoked),
	))
	want := []Finding{{NotInInventory, "ghost-01", "ACTIVE requests for it: 2; the inventory does not list it"}}
	if !reflect.DeepEqual(report.Findings, want) {
		t.Errorf("findings:\n got %+v\nwant %+v", report.Findings, want)
	}
	// Five requests are ACTIVE: the three of the inventory and the two of ghost-01.
	if report.Active != 5 || report.Devices != 3 {
		t.Errorf("the report counts the devices of the inventory and every ACTIVE request: %+v", report)
	}
}

// The findings are in one order, whatever order the store lists its records in: by kind, then
// by device.
func TestFindingsAreInOneOrder(t *testing.T) {
	all := []enrollment.Request{
		request("r1", "ghost-01", []string{"PEER"}),
		request("r2", "srv-01", []string{"PEER", "EGRESS"}),
		request("r3", "gw-01", []string{"PEER"}, enrollment.StatusRevoked),
	}
	want := []string{"NOT_ACTIVE gw-01", "NOT_ENROLLED relay-01", "NOT_IN_INVENTORY ghost-01", "ROLE_NOT_GIVEN srv-01"}
	for name, order := range map[string][]int{"as created": {0, 1, 2}, "newest first": {2, 1, 0}, "otherwise": {1, 2, 0}} {
		var shuffled []enrollment.Request
		for _, i := range order {
			shuffled = append(shuffled, all[i])
		}
		if got := summarized(check(t, storeWith(t, shuffled...)).Findings); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}

// A store that cannot be read completely is not reconciled: the check fails instead of passing
// on the part it could read.
type failingStore struct {
	enrollment.Store
	err error
}

func (f failingStore) List() ([]enrollment.Request, error) { return nil, f.err }

func TestWithoutAnInventoryOrAReadableStoreItIsAnError(t *testing.T) {
	_, err := Check(testInventory(t), failingStore{Store: enrollment.NewMemoryStore(), err: errors.New("no such column")})
	if err == nil || !strings.Contains(err.Error(), "read the enrollment records: no such column") {
		t.Errorf("want the error of the store, got %v", err)
	}
	if _, err := Check(nil, enrollment.NewMemoryStore()); err == nil {
		t.Error("without an inventory nothing can be reconciled")
	}
	if _, err := Check(testInventory(t), nil); err == nil {
		t.Error("without a store nothing can be reconciled")
	}
}

// An empty store and an inventory of three devices disagree three times.
func TestAnEmptyStoreDisagreesWithEveryDevice(t *testing.T) {
	report := check(t, enrollment.NewMemoryStore())
	if report.Agree() || report.Active != 0 || report.Devices != 3 || len(report.Findings) != 3 {
		t.Errorf("want a finding for each device of the inventory, got %+v", report)
	}
}
