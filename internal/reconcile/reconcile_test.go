package reconcile

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/wmqfl861/MRSN861/internal/enrollment"
	"github.com/wmqfl861/MRSN861/internal/enrollment/enrollmenttest"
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

// othersAgree makes the gateway and the relay of the inventory agree with their records, so that
// a test can change one device and be answered with one finding.
func othersAgree(t *testing.T, r *enrollmenttest.Records) {
	t.Helper()
	r.Active(t, "gw-01", "EGRESS")
	r.Active(t, "relay-01", "RELAY")
}

func check(t *testing.T, records []enrollment.Request) Report {
	t.Helper()
	report, err := Check(testInventory(t), records)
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
// evidence, whichever order the roles were listed in.
func TestAgreement(t *testing.T) {
	r := enrollmenttest.New(t)
	r.Active(t, "srv-01")
	r.Active(t, "gw-01", "EGRESS")
	r.Expired(t, "relay-01", "RELAY")
	r.Active(t, "relay-01", "RELAY")
	report := check(t, r.All(t))
	if !report.Agree() || report.Findings == nil {
		t.Fatalf("want agreement, got %+v", report)
	}
	if report.Devices != 3 || report.Active != 3 {
		t.Errorf("the report counts the devices of the inventory and the ACTIVE requests: %+v", report)
	}
	// With nothing to report the findings are an empty list, not null.
	encoded, err := json.Marshal(report)
	if err != nil || !strings.Contains(string(encoded), `"findings":[]`) {
		t.Errorf("a report that agrees encodes an empty list of findings: %s, %v", encoded, err)
	}
}

// A device the inventory gives roles to is authorized by its ACTIVE request only. A request
// that is pending, provisioning or ended authorizes nothing, and neither does a record in the
// migration quarantine, which is audit data.
func TestADeviceWithoutAnActiveRequest(t *testing.T) {
	cases := map[string]struct {
		write func(t *testing.T, r *enrollmenttest.Records)
		want  Finding
	}{
		"never enrolled":             {func(t *testing.T, r *enrollmenttest.Records) {}, Finding{NotEnrolled, "srv-01", "the inventory gives it PEER, and the enrollment store has no request for it"}},
		"pending":                    {func(t *testing.T, r *enrollmenttest.Records) { r.Pending(t, "srv-01") }, Finding{NotActive, "srv-01", "the inventory gives it PEER, and no request for it is ACTIVE; the latest one is PENDING"}},
		"approved, but not redeemed": {func(t *testing.T, r *enrollmenttest.Records) { r.Approved(t, "srv-01") }, Finding{NotActive, "srv-01", "the inventory gives it PEER, and no request for it is ACTIVE; the latest one is APPROVED"}},
		"provisioning":               {func(t *testing.T, r *enrollmenttest.Records) { r.Provisioning(t, "srv-01") }, Finding{NotActive, "srv-01", "the inventory gives it PEER, and no request for it is ACTIVE; the latest one is PROVISIONING"}},
		"revoked":                    {func(t *testing.T, r *enrollmenttest.Records) { r.Revoked(t, "srv-01") }, Finding{NotActive, "srv-01", "the inventory gives it PEER, and no request for it is ACTIVE; the latest one is REVOKED"}},
		"rejected":                   {func(t *testing.T, r *enrollmenttest.Records) { r.Rejected(t, "srv-01") }, Finding{NotActive, "srv-01", "the inventory gives it PEER, and no request for it is ACTIVE; the latest one is REJECTED"}},
		"expired":                    {func(t *testing.T, r *enrollmenttest.Records) { r.Expired(t, "srv-01") }, Finding{NotActive, "srv-01", "the inventory gives it PEER, and no request for it is ACTIVE; the latest one is EXPIRED"}},
		"the latest of two ended requests is named": {func(t *testing.T, r *enrollmenttest.Records) {
			r.Expired(t, "srv-01")
			r.Revoked(t, "srv-01")
		}, Finding{NotActive, "srv-01", "the inventory gives it PEER, and no request for it is ACTIVE; the latest one is REVOKED"}},
		"an earlier request is still pending": {func(t *testing.T, r *enrollmenttest.Records) {
			r.Pending(t, "srv-01")
			r.Expired(t, "srv-01")
		}, Finding{NotActive, "srv-01", "the inventory gives it PEER, and no request for it is ACTIVE; the latest one is EXPIRED"}},
		"quarantined by the migration": {func(t *testing.T, r *enrollmenttest.Records) { r.Quarantined(t, "srv-01") }, Finding{NotActive, "srv-01", "the inventory gives it PEER, and no request for it is ACTIVE; the latest one is LEGACY_RECONCILIATION"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := enrollmenttest.New(t)
			othersAgree(t, r)
			tc.write(t, r)
			if got := check(t, r.All(t)).Findings; !reflect.DeepEqual(got, []Finding{tc.want}) {
				t.Errorf("want exactly %+v, got %+v", tc.want, got)
			}
		})
	}
}

// The roles have to agree in both directions. A role the inventory gives and the owner never
// approved is a role without approval; a role the owner approved and the inventory does not
// give is a role held beyond the desired state.
func TestRolesThatDisagree(t *testing.T) {
	r := enrollmenttest.New(t)
	r.Active(t, "srv-01", "RELAY", "EGRESS") // approved more than the inventory gives
	r.Active(t, "gw-01")                     // a gateway whose EGRESS was never approved
	r.Active(t, "relay-01", "ROUTING_PEER")  // one role missing, one extra
	want := []Finding{
		{RoleNotApproved, "gw-01", "the inventory gives it EGRESS, and its ACTIVE request did not approve that role"},
		{RoleNotApproved, "relay-01", "the inventory gives it RELAY, and its ACTIVE request did not approve that role"},
		{RoleNotGiven, "relay-01", "its ACTIVE request approved ROUTING_PEER for it, and the inventory does not give it that role"},
		{RoleNotGiven, "srv-01", "its ACTIVE request approved EGRESS for it, and the inventory does not give it that role"},
		{RoleNotGiven, "srv-01", "its ACTIVE request approved RELAY for it, and the inventory does not give it that role"},
	}
	if got := check(t, r.All(t)).Findings; !reflect.DeepEqual(got, want) {
		t.Errorf("findings:\n got %+v\nwant %+v", got, want)
	}
}

// Two ACTIVE requests for one device leave open which of them is the device. That is reported,
// and the roles are not compared against either.
func TestSeveralActiveRequestsForOneDevice(t *testing.T) {
	r := enrollmenttest.New(t)
	othersAgree(t, r)
	r.Active(t, "srv-01")
	r.Active(t, "srv-01", "EGRESS")
	report := check(t, r.All(t))
	want := []Finding{{SeveralActive, "srv-01", "ACTIVE requests for it: 2; which one is the device cannot be told"}}
	if !reflect.DeepEqual(report.Findings, want) {
		t.Errorf("findings:\n got %+v\nwant %+v", report.Findings, want)
	}
	if report.Active != 4 {
		t.Errorf("every ACTIVE request is counted, also the ones that cannot be told apart: %+v", report)
	}
}

// A device that is ACTIVE on the substrate and that the inventory does not list holds access
// the desired state does not describe. It is reported once, however many requests are ACTIVE.
// A device with no ACTIVE request has no local authorization and is not reported.
func TestAnActiveDeviceTheInventoryDoesNotList(t *testing.T) {
	r := enrollmenttest.New(t)
	othersAgree(t, r)
	r.Active(t, "srv-01")
	r.Active(t, "ghost-01")
	r.Active(t, "ghost-01", "EGRESS")
	r.Revoked(t, "ghost-02")
	r.Pending(t, "ghost-03")
	report := check(t, r.All(t))
	want := []Finding{{NotInInventory, "ghost-01", "ACTIVE requests for it: 2; the inventory does not list it"}}
	if !reflect.DeepEqual(report.Findings, want) {
		t.Errorf("findings:\n got %+v\nwant %+v", report.Findings, want)
	}
	// Five requests are ACTIVE: the three of the inventory and the two of ghost-01.
	if report.Active != 5 || report.Devices != 3 {
		t.Errorf("the report counts the devices of the inventory and every ACTIVE request: %+v", report)
	}
}

// The findings are in one order, whatever order the records come in: by kind, then device, then
// message.
func TestFindingsAreInOneOrder(t *testing.T) {
	want := []string{"NOT_ACTIVE gw-01", "NOT_ENROLLED relay-01", "NOT_IN_INVENTORY ghost-01", "ROLE_NOT_GIVEN srv-01"}
	for name, order := range map[string][]int{"as written": {0, 1, 2}, "newest first": {2, 1, 0}, "otherwise": {1, 2, 0}} {
		t.Run(name, func(t *testing.T) {
			r := enrollmenttest.New(t)
			r.Active(t, "ghost-01")
			r.Active(t, "srv-01", "EGRESS")
			r.Revoked(t, "gw-01", "EGRESS")
			all := r.All(t)
			var shuffled []enrollment.Request
			for _, i := range order {
				shuffled = append(shuffled, all[i])
			}
			if got := summarized(check(t, shuffled).Findings); !reflect.DeepEqual(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

// Which of a device's requests is the latest does not depend on the order the records come in.
func TestTheLatestRequestIsTheLatestWhateverTheOrder(t *testing.T) {
	r := enrollmenttest.New(t)
	othersAgree(t, r)
	r.Expired(t, "srv-01")
	r.Revoked(t, "srv-01")
	all := r.All(t)
	want := []Finding{{NotActive, "srv-01", "the inventory gives it PEER, and no request for it is ACTIVE; the latest one is REVOKED"}}
	for name, order := range map[string][]int{"as written": {0, 1, 2, 3}, "newest first": {3, 2, 1, 0}, "otherwise": {2, 0, 3, 1}} {
		t.Run(name, func(t *testing.T) {
			var shuffled []enrollment.Request
			for _, i := range order {
				shuffled = append(shuffled, all[i])
			}
			if got := check(t, shuffled).Findings; !reflect.DeepEqual(got, want) {
				t.Errorf("got %+v, want %+v", got, want)
			}
		})
	}
}

// A finding names the device and the role or count in question, and nothing else of a record.
// Not the ID of a request, not its label, not the fingerprint or the key, not the setup key or
// the peer. The records here carry values that are easy to tell from everything else.
func TestTheFindingsCarryNothingOfARecord(t *testing.T) {
	r := enrollmenttest.New(t)
	r.Active(t, "ghost-01")
	r.Active(t, "srv-01", "EGRESS")
	r.Rejected(t, "gw-01", "EGRESS")
	report := check(t, r.All(t))
	// ghost-01 is active outside the inventory, srv-01 holds a role it was not given, and gw-01
	// is revoked and never enrolled again: four findings, of three kinds.
	if len(report.Findings) != 4 {
		t.Fatalf("the report must have findings of every kind to inspect: %+v", report)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range r.All(t) {
		for name, secret := range map[string]string{
			"the request ID":  record.ID,
			"the label":       record.Label,
			"the fingerprint": record.DeviceKeyFingerprint,
			"the setup key":   record.SubstrateSetupKeyID,
			"the peer":        record.SubstratePeerID,
			"the approver":    record.ApprovedBy,
			"the token hash":  fmt.Sprintf("%x", record.TokenHash),
		} {
			if secret != "" && strings.Contains(string(encoded), secret) {
				t.Errorf("the report carries %s: %q", name, secret)
			}
		}
	}
	for _, want := range []string{"ghost-01", "srv-01", "gw-01", "EGRESS", "NOT_ACTIVE", "NOT_IN_INVENTORY", "ROLE_NOT_GIVEN"} {
		if !strings.Contains(string(encoded), want) {
			t.Errorf("the report must say %q: %s", want, encoded)
		}
	}
}

// A record the lifecycle could not have written is not evidence. Its status and its roles may
// be anything, so the check fails instead of answering: a report of agreement made from such a
// record would be a false assurance. This holds for a device the inventory does not list too,
// where no finding would ever have named it.
func TestARecordTheLifecycleCouldNotHaveWrittenIsAnError(t *testing.T) {
	cases := map[string]struct {
		device  string
		roles   []string
		pending bool
		change  func(*enrollment.Request)
		want    string
	}{
		"an ACTIVE record without an approver":                {"srv-01", nil, false, func(r *enrollment.Request) { r.ApprovedBy = "" }, "approval is not evidence the service records"},
		"an ACTIVE record without a redemption":               {"srv-01", nil, false, func(r *enrollment.Request) { r.ConsumedAt = nil }, "redemption is not evidence the service records"},
		"an ACTIVE record without an activation":              {"srv-01", nil, false, func(r *enrollment.Request) { r.ActivatedAt = nil }, "activation is not evidence the service records"},
		"a role approved that the device did not request":     {"gw-01", []string{"EGRESS"}, false, func(r *enrollment.Request) { r.RequestedRoles = []string{"PEER"} }, "approval is not evidence the service records"},
		"a status nothing knows":                              {"srv-01", nil, false, func(r *enrollment.Request) { r.Status = "CONSUMED" }, `unknown status "CONSUMED"`},
		"an unknown status of a device outside the inventory": {"ghost-01", nil, false, func(r *enrollment.Request) { r.Status = "CONSUMED" }, `unknown status "CONSUMED"`},
		"a pending record that carries an approval":           {"ghost-01", nil, true, func(r *enrollment.Request) { r.ApprovedBy = "someone" }, "PENDING request carries evidence"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := enrollmenttest.New(t)
			othersAgree(t, r)
			r.Active(t, "srv-01")
			var record enrollment.Request
			if tc.pending {
				record = r.Pending(t, tc.device, tc.roles...)
			} else {
				record = r.Active(t, tc.device, tc.roles...)
			}
			records := r.All(t)
			// The record written last is the broken one; the others are as the service wrote them.
			records[len(records)-1] = enrollmenttest.Broken(record, tc.change)
			report, err := Check(testInventory(t), records)
			if err == nil || !strings.Contains(err.Error(), "records the lifecycle could have written") || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want an error naming the record and saying %q, got %v", tc.want, err)
			}
			if report.Findings != nil || report.Devices != 0 || report.Active != 0 {
				t.Errorf("a refused check reports nothing, got %+v", report)
			}
			if _, err := Check(testInventory(t), r.All(t)); err != nil {
				t.Errorf("the records the lifecycle wrote are read: %v", err)
			}
		})
	}
}

func TestWithoutRecordsOrAnInventory(t *testing.T) {
	if _, err := Check(nil, nil); err == nil {
		t.Error("without an inventory nothing can be reconciled")
	}
	// No record at all: every device of the inventory was never enrolled.
	report := check(t, nil)
	want := []string{"NOT_ENROLLED gw-01", "NOT_ENROLLED relay-01", "NOT_ENROLLED srv-01"}
	if got := summarized(report.Findings); !reflect.DeepEqual(got, want) || report.Agree() || report.Active != 0 || report.Devices != 3 {
		t.Errorf("got %+v, want %v", report, want)
	}
}
