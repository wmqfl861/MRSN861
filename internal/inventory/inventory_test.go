package inventory

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/wmqfl861/MRSN861/internal/policy"
	"github.com/wmqfl861/MRSN861/internal/regions"
)

// fleet is a valid inventory. It is also the document the invalid cases start from.
const fleet = `{
  "version": 1,
  "groups": ["servers", "builders"],
  "devices": [
    {"id": "hk-server-02", "region": "HK", "groups": ["builders", "servers"], "roles": ["PEER"]},
    {"id": "hk-egress-01", "region": "hk", "roles": ["EGRESS", "PEER"], "egress": {"enabled": true, "supports_ipv6": true}},
    {"id": "us-egress-01", "region": "美国", "roles": ["PEER", "EGRESS", "RELAY"], "egress": {"enabled": false}}
  ]
}`

func testRegistry(t *testing.T) *regions.Registry {
	t.Helper()
	b, err := os.ReadFile("../../configs/regions.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := regions.Load(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func parse(t *testing.T, doc string) File {
	t.Helper()
	f, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("parse fleet: %v", err)
	}
	return f
}

func TestNewRecordsTheFleet(t *testing.T) {
	inv, err := New(parse(t, fleet), testRegistry(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Regions are stored as the registry's code, whatever spelling the file used. Roles and
	// groups are sets, so they come back sorted. An egress gateway carries its constraints.
	want := []Device{
		{ID: "hk-egress-01", Region: "HK", Roles: []string{"EGRESS", "PEER"}, Egress: &Egress{Enabled: true, SupportsIPv6: true}},
		{ID: "hk-server-02", Region: "HK", Groups: []string{"builders", "servers"}, Roles: []string{"PEER"}},
		{ID: "us-egress-01", Region: "US", Roles: []string{"EGRESS", "PEER", "RELAY"}, Egress: &Egress{}},
	}
	if got := inv.Devices(); !reflect.DeepEqual(got, want) {
		t.Errorf("Devices:\n got %+v\nwant %+v", got, want)
	}
	if got, want := inv.Groups(), []string{"builders", "servers"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Groups: got %v, want %v", got, want)
	}
	for id, want := range map[string]Device{"hk-server-02": want[1], "us-egress-01": want[2]} {
		got, ok := inv.Device(id)
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("Device(%s): got %+v, %v; want %+v", id, got, ok, want)
		}
	}
	if _, ok := inv.Device("hk-server-99"); ok {
		t.Error("Device must not find a device that is not in the inventory")
	}
}

// The compiler's view of the inventory: the known scope IDs and the devices that hold the EGRESS role.
func TestPolicyInventory(t *testing.T) {
	inv, err := New(parse(t, fleet), testRegistry(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	want := map[string][]string{
		"Regions":        {"CN-MAINLAND", "HK", "MY", "US"},
		"Groups":         {"builders", "servers"},
		"Devices":        {"hk-egress-01", "hk-server-02", "us-egress-01"},
		"EgressGateways": {"hk-egress-01", "us-egress-01"},
	}
	view := inv.PolicyInventory()
	got := map[string][]string{
		"Regions":        view.Regions,
		"Groups":         view.Groups,
		"Devices":        view.Devices,
		"EgressGateways": view.EgressGateways,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("PolicyInventory:\n got %v\nwant %v", got, want)
	}
	// Where every device is. The compiler needs it to complete a context and to find conflicts
	// between the groups of one device.
	wantMemberships := map[string]policy.Membership{
		"hk-egress-01": {Region: "HK"},
		"hk-server-02": {Region: "HK", Groups: []string{"builders", "servers"}},
		"us-egress-01": {Region: "US"},
	}
	if !reflect.DeepEqual(view.Memberships, wantMemberships) {
		t.Errorf("Memberships:\n got %+v\nwant %+v", view.Memberships, wantMemberships)
	}
}

func TestPolicyInventoryIsACopyEveryTime(t *testing.T) {
	inv, err := New(parse(t, fleet), testRegistry(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	first := inv.PolicyInventory()
	first.Devices[0] = "changed"
	first.EgressGateways[0] = "changed"
	first.Groups = nil
	first.Regions = append(first.Regions, "XX")
	first.Memberships["hk-server-02"].Groups[0] = "changed"
	delete(first.Memberships, "us-egress-01")
	second := inv.PolicyInventory()
	if len(second.Devices) != 3 || second.Devices[0] != "hk-egress-01" || second.EgressGateways[0] != "hk-egress-01" || len(second.Groups) != 2 || len(second.Regions) != 4 {
		t.Errorf("changing one view must not change the inventory; the next view is %+v", *second)
	}
	if len(second.Memberships) != 3 || second.Memberships["hk-server-02"].Groups[0] != "builders" {
		t.Errorf("changing one view's memberships must not change the inventory; the next memberships are %+v", second.Memberships)
	}
}

func TestAccessorsReturnCopies(t *testing.T) {
	inv, err := New(parse(t, fleet), testRegistry(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	devices := inv.Devices()
	devices[1].Region = "US"
	devices[1].Groups[0] = "changed"
	devices[1].Roles = append(devices[1].Roles, "EGRESS")
	groups := inv.Groups()
	groups[0] = "changed"
	d, _ := inv.Device("hk-server-02")
	d.Groups[0] = "changed"
	if again, _ := inv.Device("hk-server-02"); again.Region != "HK" || !reflect.DeepEqual(again.Groups, []string{"builders", "servers"}) || !reflect.DeepEqual(again.Roles, []string{"PEER"}) {
		t.Errorf("the stored device changed: %+v", again)
	}
	if got := inv.Groups(); !reflect.DeepEqual(got, []string{"builders", "servers"}) {
		t.Errorf("the stored groups changed: %v", got)
	}
}

func TestNewAcceptsAnEmptyFleet(t *testing.T) {
	inv, err := New(File{Version: 1}, testRegistry(t))
	if err != nil {
		t.Fatalf("an inventory without devices must be valid: %v", err)
	}
	if got := inv.Devices(); len(got) != 0 {
		t.Errorf("Devices: got %v, want none", got)
	}
	if got := inv.Groups(); len(got) != 0 {
		t.Errorf("Groups: got %v, want none", got)
	}
	view := inv.PolicyInventory()
	if len(view.Regions) != 4 || len(view.Devices) != 0 || len(view.EgressGateways) != 0 {
		t.Errorf("PolicyInventory: got %+v", *view)
	}
}

func TestNewRejectsInvalidInventories(t *testing.T) {
	withDevice := func(index int, change func(*Device)) func(*File) {
		return func(f *File) { change(&f.Devices[index]) }
	}
	cases := map[string]struct {
		breakIt func(*File)
		wantErr string
	}{
		"unsupported version":          {func(f *File) { f.Version = 2 }, "unsupported inventory version 2"},
		"invalid group ID":             {func(f *File) { f.Groups = []string{"servers", "bad group"} }, `invalid group ID "bad group"`},
		"an empty group ID":            {func(f *File) { f.Groups = []string{"servers", ""} }, `invalid group ID ""`},
		"a group listed twice":         {func(f *File) { f.Groups = []string{"servers", "servers"} }, `group "servers" is listed more than once`},
		"an empty device ID":           {withDevice(0, func(d *Device) { d.ID = "" }), `invalid device ID ""`},
		"a device ID with a space":     {withDevice(0, func(d *Device) { d.ID = "hk server" }), `invalid device ID "hk server"`},
		"a device ID that is long":     {withDevice(0, func(d *Device) { d.ID = strings.Repeat("a", 129) }), `invalid device ID "`},
		"a device listed twice":        {withDevice(1, func(d *Device) { d.ID = "hk-server-02" }), `device "hk-server-02" is listed more than once`},
		"an unknown region":            {withDevice(0, func(d *Device) { d.Region = "HONGKONG-TYPO" }), `device "hk-server-02": region "HONGKONG-TYPO" is not in the region registry`},
		"a policy class as region":     {withDevice(0, func(d *Device) { d.Region = "HONG_KONG" }), `device "hk-server-02": region "HONG_KONG" is not in the region registry`},
		"an empty region":              {withDevice(0, func(d *Device) { d.Region = "" }), `device "hk-server-02": region "" is not in the region registry`},
		"an unknown group":             {withDevice(0, func(d *Device) { d.Groups = []string{"root"} }), `device "hk-server-02": unknown group "root"`},
		"a device names a group twice": {withDevice(0, func(d *Device) { d.Groups = []string{"servers", "servers"} }), `device "hk-server-02" lists group "servers" more than once`},
		"no roles":                     {withDevice(0, func(d *Device) { d.Roles = nil }), `device "hk-server-02": roles are required and must include PEER`},
		"an unknown role":              {withDevice(0, func(d *Device) { d.Roles = []string{"PEER", "ADMIN"} }), `device "hk-server-02": unknown role "ADMIN"`},
		"a role in lower case":         {withDevice(0, func(d *Device) { d.Roles = []string{"peer"} }), `device "hk-server-02": unknown role "peer"`},
		"a role listed twice":          {withDevice(0, func(d *Device) { d.Roles = []string{"PEER", "PEER"} }), `device "hk-server-02" lists role "PEER" more than once`},
		"without the PEER role":        {withDevice(0, func(d *Device) { d.Roles = []string{"EGRESS"} }), `device "hk-server-02": the PEER role is required`},
		"a gateway without PEER":       {withDevice(1, func(d *Device) { d.Roles = []string{"EGRESS"} }), `device "hk-egress-01": the PEER role is required`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := parse(t, fleet)
			tc.breakIt(&f)
			if _, err := New(f, testRegistry(t)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestNewRequiresARegionRegistry(t *testing.T) {
	if _, err := New(parse(t, fleet), nil); err == nil || !strings.Contains(err.Error(), "region registry is required") {
		t.Errorf("without a registry no device region can be checked; got %v", err)
	}
}

func TestNewIsIndependentOfTheFile(t *testing.T) {
	reg := testRegistry(t)
	f := parse(t, fleet)
	inv, err := New(f, reg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	f.Devices[0].Region = "US"
	f.Groups[0] = "changed"
	if d, _ := inv.Device("hk-server-02"); d.Region != "HK" {
		t.Errorf("the inventory must not alias the file it was built from: region is %q", d.Region)
	}
	if got := inv.Groups(); got[0] != "builders" {
		t.Errorf("the inventory must not alias the file it was built from: groups are %v", got)
	}
}

func TestParseReadsExactlyOneStrictJSONValue(t *testing.T) {
	rejected := map[string]string{
		"an unknown field":                strings.Replace(fleet, `"version": 1`, `"version": 1, "regions": ["HK"]`, 1),
		"a duplicate key":                 strings.Replace(fleet, `"groups": ["servers", "builders"]`, `"groups": ["servers"], "groups": ["builders"]`, 1),
		"a key that differs only by case": strings.Replace(fleet, `"roles": ["PEER"]}`, `"roles": ["PEER"], "Roles": ["PEER"]}`, 1),
		"a trailing value":                fleet + ` {}`,
		"a role as a string":              strings.Replace(fleet, `"roles": ["PEER"]`, `"roles": "PEER"`, 1),
	}
	for name, doc := range rejected {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse must reject it", name)
		}
	}
}

// The shipped example is what the CLI and CI read, so it has to load with the shipped registry.
func TestShippedExampleLoads(t *testing.T) {
	b, err := os.ReadFile("../../examples/inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(b)
	if err != nil {
		t.Fatalf("parse examples/inventory.json: %v", err)
	}
	inv, err := New(f, testRegistry(t))
	if err != nil {
		t.Fatalf("examples/inventory.json: %v", err)
	}
	var ids []string
	for _, d := range inv.Devices() {
		ids = append(ids, d.ID)
	}
	if want := []string{"cn-server-01", "hk-egress-01", "hk-egress-02", "hk-server-02"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("example devices: got %v, want %v", ids, want)
	}
	if want := []string{"hk-egress-01", "hk-egress-02"}; !reflect.DeepEqual(inv.PolicyInventory().EgressGateways, want) {
		t.Errorf("example egress gateways: got %v, want %v", inv.PolicyInventory().EgressGateways, want)
	}
	if want := []string{"corp-services", "docs-cidr"}; !reflect.DeepEqual(inv.setIDs, want) {
		t.Errorf("example destination sets: got %v, want %v", inv.setIDs, want)
	}
}

// encoding/json accepts a repeated key and a key that differs only in case from another, and
// silently keeps one of the values. The independent review found a policy that answered direct
// instead of deny because of it. Parse rejects both.
func TestParseRejectsWhatEncodingJSONAccepts(t *testing.T) {
	rejected := map[string]string{
		"a duplicate key":                 strings.Replace(fleet, `"groups": ["servers", "builders"]`, `"groups": ["servers"], "groups": ["builders"]`, 1),
		"a key that differs only by case": strings.Replace(fleet, `"roles": ["PEER"]}`, `"roles": ["PEER"], "Roles": ["EGRESS"]}`, 1),
	}
	for name, doc := range rejected {
		var plain File
		if err := json.Unmarshal([]byte(doc), &plain); err != nil {
			t.Errorf("%s: the case no longer shows the difference, encoding/json rejects it: %v", name, err)
		}
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse must be rejected", name)
		}
	}
}
