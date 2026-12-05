package inventory

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wmqfl861/MRSN861/internal/egress"
	"github.com/wmqfl861/MRSN861/internal/policy"
)

// egressFleet adds to the fleet what egress needs: two gateways with their constraints, the
// grants that say which device may use which gateway, and the destination sets a gateway accepts.
const egressFleet = `{
  "version": 1,
  "groups": ["servers"],
  "devices": [
    {"id": "hk-server-02", "region": "HK", "groups": ["servers"], "roles": ["PEER"]},
    {"id": "hk-egress-01", "region": "HK", "roles": ["PEER", "EGRESS"],
     "egress": {"enabled": true, "supports_ipv6": true, "destination_sets": ["docs", "corp"]}},
    {"id": "hk-egress-02", "region": "HK", "roles": ["PEER", "EGRESS"],
     "egress": {"enabled": false, "destination_sets": ["corp"]}}
  ],
  "egress_grants": [
    {"source": "hk-server-02", "gateway": "hk-egress-02"},
    {"source": "hk-server-02", "gateway": "hk-egress-01"},
    {"source": "hk-egress-01", "gateway": "hk-egress-02"}
  ],
  "destination_sets": [
    {"id": "docs", "version": 2, "compliance_ref": "approvals/destinations/docs",
     "matchers": [{"kind": "domain_exact", "value": "docs.example"}]},
    {"id": "corp", "version": 1, "compliance_ref": "approvals/destinations/corp",
     "matchers": [{"kind": "cidr", "value": "203.0.113.7/24"}, {"kind": "domain_suffix", "value": "corp.example"}]}
  ]
}`

func egressInventory(t *testing.T) *Inventory {
	t.Helper()
	inv, err := New(parse(t, egressFleet), testRegistry(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return inv
}

func TestNewRecordsEgress(t *testing.T) {
	inv := egressInventory(t)
	// Grants come back sorted, whatever order the file used.
	wantGrants := []Grant{
		{Source: "hk-egress-01", Gateway: "hk-egress-02"},
		{Source: "hk-server-02", Gateway: "hk-egress-01"},
		{Source: "hk-server-02", Gateway: "hk-egress-02"},
	}
	if got := inv.EgressGrants(); !reflect.DeepEqual(got, wantGrants) {
		t.Errorf("EgressGrants:\n got %+v\nwant %+v", got, wantGrants)
	}
	one, _ := inv.Device("hk-egress-01")
	two, _ := inv.Device("hk-egress-02")
	server, _ := inv.Device("hk-server-02")
	if one.Egress == nil || !one.Egress.Enabled || !one.Egress.SupportsIPv6 || !reflect.DeepEqual(one.Egress.DestinationSets, []string{"corp", "docs"}) {
		t.Errorf("hk-egress-01: got %+v", one.Egress)
	}
	if two.Egress == nil || two.Egress.Enabled || two.Egress.SupportsIPv6 || !reflect.DeepEqual(two.Egress.DestinationSets, []string{"corp"}) {
		t.Errorf("hk-egress-02: an omitted flag is false, got %+v", two.Egress)
	}
	if server.Egress != nil {
		t.Errorf("hk-server-02 holds no EGRESS role and must have no constraints, got %+v", server.Egress)
	}
	// Sets come back sorted by ID, with normalized matchers.
	wantSets := []DestinationSet{
		{ID: "corp", Version: 1, ComplianceRef: "approvals/destinations/corp", Matchers: []policy.Matcher{
			{Kind: "cidr", Value: "203.0.113.0/24"},
			{Kind: "domain_suffix", Value: "*.corp.example"},
		}},
		{ID: "docs", Version: 2, ComplianceRef: "approvals/destinations/docs", Matchers: []policy.Matcher{{Kind: "domain_exact", Value: "docs.example"}}},
	}
	if got := inv.DestinationSets(); !reflect.DeepEqual(got, wantSets) {
		t.Errorf("DestinationSets:\n got %+v\nwant %+v", got, wantSets)
	}
	// The compiler reads the sets from its view of the inventory.
	view := inv.PolicyInventory()
	wantView := map[string]policy.DestinationSet{
		"corp": {ComplianceRef: "approvals/destinations/corp", Matchers: []policy.Matcher{{Kind: "cidr", Value: "203.0.113.0/24"}, {Kind: "domain_suffix", Value: "*.corp.example"}}},
		"docs": {ComplianceRef: "approvals/destinations/docs", Matchers: []policy.Matcher{{Kind: "domain_exact", Value: "docs.example"}}},
	}
	if !reflect.DeepEqual(view.DestinationSets, wantView) {
		t.Errorf("PolicyInventory().DestinationSets:\n got %+v\nwant %+v", view.DestinationSets, wantView)
	}
}

func TestEgressAccessorsReturnCopies(t *testing.T) {
	inv := egressInventory(t)
	grants := inv.EgressGrants()
	grants[0].Source = "changed"
	sets := inv.DestinationSets()
	sets[0].Matchers[0].Value = "changed"
	sets[0].ComplianceRef = "changed"
	d, _ := inv.Device("hk-egress-01")
	d.Egress.DestinationSets[0] = "changed"
	d.Egress.Enabled = false
	view := inv.PolicyInventory()
	view.DestinationSets["corp"].Matchers[0].Value = "changed"
	auth := inv.Authorizations()
	auth["hk-server-02"]["hk-egress-01"] = false
	delete(auth, "hk-egress-01")
	if again := inv.EgressGrants(); again[0].Source != "hk-egress-01" {
		t.Errorf("the stored grants changed: %+v", again)
	}
	if again := inv.DestinationSets(); again[0].Matchers[0].Value != "203.0.113.0/24" || again[0].ComplianceRef != "approvals/destinations/corp" {
		t.Errorf("the stored sets changed: %+v", again)
	}
	if again, _ := inv.Device("hk-egress-01"); !again.Egress.Enabled || again.Egress.DestinationSets[0] != "corp" {
		t.Errorf("the stored gateway changed: %+v", again.Egress)
	}
	if again := inv.PolicyInventory().DestinationSets["corp"].Matchers[0].Value; again != "203.0.113.0/24" {
		t.Errorf("the compiler's view changed: %q", again)
	}
	if again := inv.Authorizations(); !again["hk-server-02"]["hk-egress-01"] || !again["hk-egress-01"]["hk-egress-02"] {
		t.Errorf("the stored authorizations changed: %+v", again)
	}
}

// Authorizations is the snapshot the egress selector reads: exactly the grants of the inventory,
// keyed by source and then by gateway. A device without a grant authorizes nothing.
func TestAuthorizations(t *testing.T) {
	inv := egressInventory(t)
	want := map[string]map[string]bool{
		"hk-egress-01": {"hk-egress-02": true},
		"hk-server-02": {"hk-egress-01": true, "hk-egress-02": true},
	}
	if got := inv.Authorizations(); !reflect.DeepEqual(got, want) {
		t.Errorf("Authorizations:\n got %+v\nwant %+v", got, want)
	}
	// A device without grants has no entry: the selector reads a nil map as no authorization.
	if _, ok := inv.Authorizations()["hk-egress-02"]; ok {
		t.Error("hk-egress-02 is granted nothing and must have no entry")
	}
	empty, err := New(File{Version: 1, Devices: []Device{{ID: "d", Region: "HK", Roles: []string{"PEER"}}}}, testRegistry(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := empty.Authorizations(); len(got) != 0 {
		t.Errorf("an inventory without grants authorizes nobody, got %+v", got)
	}
}

// GatewayCandidate is the state of a gateway that the inventory knows: it holds the EGRESS role,
// whether it is enabled, which address families it carries and which destination sets it accepts.
// Health, reachability and measurements are telemetry that the caller adds.
func TestGatewayCandidate(t *testing.T) {
	inv := egressInventory(t)
	one, ok := inv.GatewayCandidate("hk-egress-01")
	if !ok || !reflect.DeepEqual(one, egress.Candidate{ID: "hk-egress-01", Approved: true, Enabled: true, SupportsIPv6: true, AllowedDestinations: []string{"corp", "docs"}}) {
		t.Errorf("hk-egress-01: got %+v, %v", one, ok)
	}
	two, ok := inv.GatewayCandidate("hk-egress-02")
	if !ok || !reflect.DeepEqual(two, egress.Candidate{ID: "hk-egress-02", Approved: true, AllowedDestinations: []string{"corp"}}) {
		t.Errorf("hk-egress-02: got %+v, %v", two, ok)
	}
	for _, id := range []string{"hk-server-02", "hk-server-99"} {
		if c, ok := inv.GatewayCandidate(id); ok {
			t.Errorf("%s is not an egress gateway, got %+v", id, c)
		}
	}
	// The candidate's destination sets are a copy.
	one.AllowedDestinations[0] = "changed"
	if again, _ := inv.GatewayCandidate("hk-egress-01"); again.AllowedDestinations[0] != "corp" {
		t.Errorf("the stored gateway changed: %+v", again)
	}
}

// The authorization source the selector was missing: with the snapshot and the candidates from the
// inventory, a device reaches only the gateways it is granted, that are enabled, and that accept
// the destination.
func TestSelectorUsesTheInventory(t *testing.T) {
	inv := egressInventory(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	healthy := func(ids ...string) []egress.Candidate {
		out := make([]egress.Candidate, 0, len(ids))
		for _, id := range ids {
			c, ok := inv.GatewayCandidate(id)
			if !ok {
				t.Fatalf("%s is not a gateway", id)
			}
			// Telemetry is the caller's, not the inventory's.
			c.Healthy, c.Reachable, c.MeasuredAt, c.LatencyMS = true, true, now, 10
			out = append(out, c)
		}
		return out
	}
	choose := func(source, destination string, candidates ...string) (egress.Decision, error) {
		return egress.Select(egress.Request{
			Mode: egress.ModePolicy, SourceDevice: source, Destination: destination, Now: now,
			Candidates: healthy(candidates...), GatewayAuthorizations: inv.Authorizations(),
		})
	}
	// hk-server-02 is granted both gateways. hk-egress-02 is disabled, so hk-egress-01 carries it.
	if d, err := choose("hk-server-02", "docs", "hk-egress-01", "hk-egress-02"); err != nil || d.GatewayID != "hk-egress-01" {
		t.Errorf("hk-server-02: want hk-egress-01, got %+v, %v", d, err)
	}
	cases := map[string]struct {
		source, destination string
		candidates          []string
	}{
		"a device without a grant":                {"hk-egress-02", "corp", []string{"hk-egress-01"}},
		"a gateway the source is not granted":     {"hk-egress-01", "corp", []string{"hk-egress-01"}}, // it would be its own gateway
		"a destination the gateway does not take": {"hk-server-02", "other", []string{"hk-egress-01"}},
		"a disabled gateway":                      {"hk-server-02", "corp", []string{"hk-egress-02"}},
	}
	for name, tc := range cases {
		if d, err := choose(tc.source, tc.destination, tc.candidates...); !errors.Is(err, egress.ErrNoEligibleGateway) {
			t.Errorf("%s: want no eligible gateway, got %+v, %v", name, d, err)
		}
	}
}

func TestNewRejectsInvalidEgress(t *testing.T) {
	cases := map[string]struct {
		breakIt func(*File)
		wantErr string
	}{
		"the EGRESS role without constraints": {
			func(f *File) { f.Devices[1].Egress = nil },
			`device "hk-egress-01": the EGRESS role needs its egress constraints`},
		"constraints without the EGRESS role": {
			func(f *File) { f.Devices[1].Roles = []string{"PEER"} },
			`device "hk-egress-01": egress constraints without the EGRESS role`},
		"an unknown destination set of a gateway": {
			func(f *File) { f.Devices[1].Egress.DestinationSets = []string{"nope"} },
			`device "hk-egress-01": unknown destination set "nope"`},
		"a destination set a gateway lists twice": {
			func(f *File) { f.Devices[1].Egress.DestinationSets = []string{"corp", "corp"} },
			`device "hk-egress-01" lists destination set "corp" more than once`},
		"a grant from an unknown device": {
			func(f *File) { f.EgressGrants[0].Source = "ghost" },
			`egress grant: source device "ghost" is not in the inventory`},
		"a grant to an unknown gateway": {
			func(f *File) { f.EgressGrants[0].Gateway = "ghost" },
			`egress grant: gateway "ghost" is not in the inventory`},
		"a grant to a device without the EGRESS role": {
			func(f *File) { f.EgressGrants[0].Gateway = "hk-server-02" },
			`egress grant: gateway "hk-server-02" does not hold the EGRESS role`},
		"a device granted as its own gateway": {
			func(f *File) { f.EgressGrants[0] = Grant{Source: "hk-egress-01", Gateway: "hk-egress-01"} },
			`egress grant: device "hk-egress-01" cannot be its own gateway`},
		"a grant listed twice": {
			func(f *File) { f.EgressGrants[1] = f.EgressGrants[0] },
			`egress grant from "hk-server-02" to "hk-egress-02" is listed more than once`},
		"an invalid destination set ID": {
			func(f *File) { f.DestinationSets[0].ID = "bad set" },
			`invalid destination set ID "bad set"`},
		"a destination set listed twice": {
			func(f *File) { f.DestinationSets[1].ID = "docs" },
			`destination set "docs" is listed more than once`},
		"a destination set without a version": {
			func(f *File) { f.DestinationSets[0].Version = 0 },
			`destination set "docs": version must be at least 1, got 0`},
		"a destination set without the owner's confirmation": {
			func(f *File) { f.DestinationSets[0].ComplianceRef = "" },
			`destination set "docs": compliance_ref is required`},
		"a destination set with a blank confirmation": {
			func(f *File) { f.DestinationSets[0].ComplianceRef = "  " },
			`destination set "docs": compliance_ref is required`},
		"a destination set without matchers": {
			func(f *File) { f.DestinationSets[0].Matchers = nil },
			`destination set "docs": a destination set needs at least one matcher`},
		"a destination set with an invalid matcher": {
			func(f *File) { f.DestinationSets[0].Matchers[0].Value = "bad domain" },
			`destination set "docs": destination set matcher 1: invalid domain`},
		"a destination set that repeats a matcher": {
			func(f *File) {
				f.DestinationSets[0].Matchers = []policy.Matcher{{Kind: "domain_exact", Value: "docs.example"}, {Kind: "domain_exact", Value: "docs.example."}}
			},
			`destination set "docs": destination set lists domain_exact "docs.example" more than once`},
		"a matcher with a port": {
			func(f *File) { f.DestinationSets[0].Matchers[0].Port = 443 },
			`destination set "docs": destination set matcher 1 takes no protocol or port`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := parse(t, egressFleet)
			tc.breakIt(&f)
			if _, err := New(f, testRegistry(t)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// The strict reader rejects a field that is not part of the schema. A protocol on a set matcher is
// part of the schema and is rejected by New instead.
func TestParseRejectsUnknownFieldsOfEgress(t *testing.T) {
	rejected := map[string]string{
		"an unknown flag of the egress constraints": strings.Replace(egressFleet, `"enabled": true`, `"enabled": true, "priority": 1`, 1),
		"an unknown field of a grant":               strings.Replace(egressFleet, `"gateway": "hk-egress-02"}`, `"gateway": "hk-egress-02", "priority": 1}`, 1),
	}
	for name, doc := range rejected {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse must reject it", name)
		}
	}
}

// The compiler's view carries the grants and the destination sets of each gateway. That is what
// the compiler checks the egress rules of a policy against.
func TestPolicyInventoryCarriesTheEgressGraph(t *testing.T) {
	inv := egressInventory(t)
	view := inv.PolicyInventory()
	wantAuth := map[string]map[string]bool{
		"hk-egress-01": {"hk-egress-02": true},
		"hk-server-02": {"hk-egress-01": true, "hk-egress-02": true},
	}
	wantSets := map[string][]string{"hk-egress-01": {"corp", "docs"}, "hk-egress-02": {"corp"}}
	if !reflect.DeepEqual(view.EgressAuthorizations, wantAuth) || !reflect.DeepEqual(view.GatewayDestinationSets, wantSets) {
		t.Errorf("the view's egress graph:\n got %+v, %+v\nwant %+v, %+v", view.EgressAuthorizations, view.GatewayDestinationSets, wantAuth, wantSets)
	}
	view.EgressAuthorizations["hk-server-02"]["hk-egress-01"] = false
	view.GatewayDestinationSets["hk-egress-01"][0] = "changed"
	if again := inv.PolicyInventory(); !again.EgressAuthorizations["hk-server-02"]["hk-egress-01"] || again.GatewayDestinationSets["hk-egress-01"][0] != "corp" {
		t.Errorf("changing one view must not change the inventory: %+v, %+v", again.EgressAuthorizations, again.GatewayDestinationSets)
	}

	// Through the real inventory, the compiler refuses an egress rule that no device can use,
	// and one whose gateway does not accept the set the rule matches by.
	rule := func(match policy.Matcher, action policy.Action) policy.Policy {
		return policy.Policy{Version: 1, Default: policy.Action{Kind: "deny"}, Rules: []policy.Rule{{
			ID: "r", Effect: "allow", ComplianceRef: "approval/1", Scope: policy.Scope{Kind: "device", ID: "hk-server-02"}, Match: match, Action: action,
		}}}
	}
	suffix := policy.Matcher{Kind: "domain_suffix", Value: "*.example.com"}
	// hk-server-02 is granted hk-egress-02, so the rule compiles.
	if _, err := policy.CompileWithInventory(rule(suffix, policy.Action{Kind: "egress", Gateway: "hk-egress-02"}), inv.PolicyInventory()); err != nil {
		t.Errorf("a granted device must compile: %v", err)
	}
	ungranted := policy.Policy{Version: 1, Default: policy.Action{Kind: "deny"}, Rules: []policy.Rule{{
		ID: "r", Effect: "allow", ComplianceRef: "approval/1", Scope: policy.Scope{Kind: "device", ID: "hk-egress-01"},
		Match: suffix, Action: policy.Action{Kind: "egress", Gateway: "hk-egress-01"},
	}}}
	_, err := policy.CompileWithInventory(ungranted, inv.PolicyInventory())
	if err == nil || !strings.Contains(err.Error(), `rule r: device "hk-egress-01" is not authorized to use egress gateway "hk-egress-01"`) {
		t.Errorf("want the authorization error, got %v", err)
	}
	_, err = policy.CompileWithInventory(rule(policy.Matcher{Kind: "set", Value: "docs"}, policy.Action{Kind: "egress", Gateway: "hk-egress-02"}), inv.PolicyInventory())
	if err == nil || !strings.Contains(err.Error(), `rule r: egress gateway "hk-egress-02" does not accept destination set "docs"`) {
		t.Errorf("want the destination set error, got %v", err)
	}
}

// Set IDs are exact. Two sets that differ only in case are two sets, each with its own members
// and its own confirmation, and a gateway that accepts one does not accept the other. The
// compiler and the selector have to agree on that, or the selector sends a rule's traffic to a
// gateway the compiler refused.
func TestSetsThatDifferOnlyInCaseAreTwoSets(t *testing.T) {
	f := parse(t, egressFleet)
	f.DestinationSets = append(f.DestinationSets, DestinationSet{
		ID: "Docs", Version: 1, ComplianceRef: "approvals/destinations/upper-docs",
		Matchers: []policy.Matcher{{Kind: "domain_exact", Value: "upper.example"}},
	})
	inv, err := New(f, testRegistry(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// The compiler: hk-egress-01 accepts docs and corp, not Docs.
	upper := policy.Policy{Version: 1, Default: policy.Action{Kind: "deny"}, Rules: []policy.Rule{{
		ID: "r", Effect: "allow", Scope: policy.Scope{Kind: "device", ID: "hk-server-02"},
		Match: policy.Matcher{Kind: "set", Value: "Docs"}, Action: policy.Action{Kind: "egress", Gateway: "hk-egress-01"},
	}}}
	if _, err := policy.CompileWithInventory(upper, inv.PolicyInventory()); err == nil || !strings.Contains(err.Error(), `rule r: egress gateway "hk-egress-01" does not accept destination set "Docs"`) {
		t.Errorf("the compiler must refuse the set the gateway does not accept, got %v", err)
	}
	// The selector: for the tag Docs the same gateway is not eligible; for docs it is.
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	gateway, _ := inv.GatewayCandidate("hk-egress-01")
	gateway.Healthy, gateway.Reachable, gateway.MeasuredAt, gateway.LatencyMS = true, true, now, 10
	for tag, wantErr := range map[string]bool{"Docs": true, "docs": false} {
		d, err := egress.Select(egress.Request{
			Mode: egress.ModePolicy, SourceDevice: "hk-server-02", Destination: tag, Now: now,
			Candidates: []egress.Candidate{gateway}, GatewayAuthorizations: inv.Authorizations(),
		})
		if wantErr && !errors.Is(err, egress.ErrNoEligibleGateway) {
			t.Errorf("%s: want no eligible gateway, got %+v, %v", tag, d, err)
		}
		if !wantErr && (err != nil || d.GatewayID != "hk-egress-01") {
			t.Errorf("%s: want hk-egress-01, got %+v, %v", tag, d, err)
		}
	}
}
