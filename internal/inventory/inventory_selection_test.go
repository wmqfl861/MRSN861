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

// fleetWith is egressFleet after a change.
func fleetWith(t *testing.T, change func(*File)) *Inventory {
	t.Helper()
	f := parse(t, egressFleet)
	change(&f)
	inv, err := New(f, testRegistry(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return inv
}

// selectionFleet is egressFleet with both gateways enabled, so that a primary and a backup can
// both carry traffic. hk-server-02 is granted both.
func selectionFleet(t *testing.T, change ...func(*File)) *Inventory {
	t.Helper()
	return fleetWith(t, func(f *File) {
		f.Devices[2].Egress.Enabled = true // hk-egress-02
		for _, c := range change {
			c(f)
		}
	})
}

// selectionPolicy routes one device, for the destinations of one set, through a primary and a
// backup that both accept the set.
func selectionPolicy() policy.Policy {
	return policy.Policy{Version: 1, Default: policy.Action{Kind: "deny"}, Rules: []policy.Rule{{
		ID: "pinned", Effect: "allow", Scope: policy.Scope{Kind: "device", ID: "hk-server-02"},
		Match:  policy.Matcher{Kind: "set", Value: "corp"},
		Action: policy.Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: "hk-egress-02"},
	}}}
}

var observed = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

// observe adds what only the running device knows: the clock and a healthy measurement.
func observe(req *egress.Request) {
	req.Now = observed
	for j := range req.Candidates {
		req.Candidates[j].Healthy, req.Candidates[j].Reachable = true, true
		req.Candidates[j].MeasuredAt, req.Candidates[j].LatencyMS = observed, 10
	}
}

// A decision is made for the device that will use it. The rule is scoped to hk-server-02. Another
// device that is granted the same gateway gets its own decision for the same destination: the
// rule does not reach it, and there is no request to build. The decision therefore cannot be
// made for one device and handed to another.
func TestBindingEvaluatesForTheDeviceThatUsesTheRequest(t *testing.T) {
	inv := selectionFleet(t)
	compiled, err := policy.CompileWithInventory(selectionPolicy(), inv.PolicyInventory())
	if err != nil {
		t.Fatal(err)
	}
	b, err := inv.Bind(compiled)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	inSet := policy.Destination{Domain: "a.corp.example"}
	d, req, err := b.Request("hk-server-02", inSet)
	if err != nil || d.Action.Kind != "egress" || d.DestinationSet != "corp" || req == nil {
		t.Fatalf("the device of the rule: want an egress decision and a request, got %+v, %v, err %v", d, req, err)
	}
	if req.Mode != egress.ModeFixed || req.SourceDevice != "hk-server-02" || req.PrimaryGateway != "hk-egress-01" || !reflect.DeepEqual(req.BackupGateways, []string{"hk-egress-02"}) {
		t.Errorf("the action's gateways are the configured list of a FIXED selection: %+v", req)
	}
	if req.Destination != "corp" || req.FailureMode != egress.FailClosed || req.IPv6Mode != egress.IPv6Block || !reflect.DeepEqual(req.GatewayAuthorizations, inv.Authorizations()) {
		t.Errorf("the tag, the modes and the grants come from the decision and the inventory: %+v", req)
	}
	var ids []string
	for _, c := range req.Candidates {
		ids = append(ids, c.ID)
		if c.MeasuredAt != (time.Time{}) || c.Healthy || c.Reachable {
			t.Errorf("a candidate carries an observation the inventory does not have: %+v", c)
		}
	}
	if !reflect.DeepEqual(ids, []string{"hk-egress-01", "hk-egress-02"}) || req.Now != (time.Time{}) {
		t.Errorf("candidates %v, now %v: the request carries no clock and no measurement", ids, req.Now)
	}
	// Without the observations of the device the selector refuses the request; with them the
	// configured order decides.
	if _, err := egress.Select(*req); !errors.Is(err, egress.ErrInvalidRequest) {
		t.Errorf("without a clock: want an invalid request, got %v", err)
	}
	observe(req)
	if got, err := egress.Select(*req); err != nil || got.GatewayID != "hk-egress-01" {
		t.Errorf("with observations: want the primary, got %+v, %v", got, err)
	}
	req.Candidates[0].Healthy = false
	if got, err := egress.Select(*req); err != nil || got.GatewayID != "hk-egress-02" {
		t.Errorf("the primary failing: want the backup, got %+v, %v", got, err)
	}
	// The request shares nothing with the inventory or with the binding.
	req.GatewayAuthorizations["hk-server-02"]["hk-egress-01"] = false
	req.Candidates[0].AllowedDestinations[0] = "changed"
	if again := inv.Authorizations(); !again["hk-server-02"]["hk-egress-01"] {
		t.Errorf("changing the request changed the inventory: %+v", again)
	}

	// Another device, the same destination: its own decision, and no request.
	d, req, err = b.Request("hk-egress-02", inSet)
	if err != nil || req != nil || d.Action.Kind != "deny" || len(d.RuleIDs) != 0 {
		t.Errorf("a device the rule is not scoped to: want the policy default and no request, got %+v, %v, err %v", d, req, err)
	}
	// A destination outside the set: no request either.
	if d, req, err = b.Request("hk-server-02", policy.Destination{Domain: "other.example"}); err != nil || req != nil || d.Action.Kind != "deny" {
		t.Errorf("a destination outside the set: want the policy default and no request, got %+v, %v, err %v", d, req, err)
	}
	// The device has to be one the inventory knows, and it has to be named.
	if _, _, err = b.Request("ghost", inSet); err == nil || !strings.Contains(err.Error(), `device "ghost" is not in the inventory`) {
		t.Errorf("an unknown device: want the evaluation error, got %v", err)
	}
	if _, req, err = b.Request("", inSet); err == nil || !strings.Contains(err.Error(), "the source device is required") || req != nil {
		t.Errorf("without a device: want an error and no request, got %+v, %v", req, err)
	}
}

// A decision that no gateway can be told to carry is not bound: a rule with explicit matchers,
// and a bare any rule with an egress action, name no destination set, and the set is the tag.
// The decision is returned with the error, so that the caller sees which rule it was.
func TestBindingRefusesADecisionWithoutADestinationSet(t *testing.T) {
	inv := selectionFleet(t)
	rule := func(match policy.Matcher) policy.Policy {
		return policy.Policy{Version: 1, Default: policy.Action{Kind: "deny"}, Rules: []policy.Rule{{
			ID: "r", Effect: "allow", ComplianceRef: "approval/1", Scope: policy.Scope{Kind: "device", ID: "hk-server-02"},
			Match: match, Action: policy.Action{Kind: "egress", Gateway: "hk-egress-01"},
		}}}
	}
	for name, p := range map[string]policy.Policy{
		"a rule with an explicit matcher":       rule(policy.Matcher{Kind: "domain_suffix", Value: "*.corp.example"}),
		"a bare any rule with an egress action": rule(policy.Matcher{Kind: "any"}),
	} {
		compiled, err := policy.CompileWithInventory(p, inv.PolicyInventory())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, err := inv.Bind(compiled)
		if err != nil {
			t.Fatal(err)
		}
		d, req, err := b.Request("hk-server-02", policy.Destination{Domain: "a.corp.example"})
		if !errors.Is(err, ErrNoDestinationTag) || req != nil || d.Action.Kind != "egress" || !reflect.DeepEqual(d.RuleIDs, []string{"r"}) {
			t.Errorf("%s: want the decision, no request and ErrNoDestinationTag, got %+v, %v, %v", name, d, req, err)
		}
	}
}

// The compiler does not count the gateways of a rule as devices that can use it, because the
// selector refuses a FIXED request whose source is one of the configured gateways. A backup that
// only the primary gateway is granted is refused before anything can be bound.
func TestTheGatewaysOfARuleAreNotTheDevicesThatUseIt(t *testing.T) {
	inv := selectionFleet(t, func(f *File) {
		f.EgressGrants = []Grant{{Source: "hk-server-02", Gateway: "hk-egress-01"}, {Source: "hk-egress-01", Gateway: "hk-egress-02"}}
	})
	_, err := policy.CompileWithInventory(selectionPolicy(), inv.PolicyInventory())
	if err == nil || !strings.Contains(err.Error(), `rule pinned: device "hk-server-02" is not authorized to use backup egress gateway "hk-egress-02"`) {
		t.Fatalf("want the backup to be reported, got %v", err)
	}
}

// A compiled policy and the inventory it was compiled against are one version. The binding
// refuses a policy that was compiled against another version of the inventory, or against none.
// A decision of an earlier version must not select a gateway for a destination that the current
// inventory has taken out of its set.
func TestBindingRequiresThePolicyOfThisInventoryVersion(t *testing.T) {
	inv := selectionFleet(t)
	if _, err := inv.Bind(nil); err == nil {
		t.Fatal("without a policy nothing can be bound")
	}
	// A permissive compile has no inventory. Its rule is written out, because a permissive
	// compile cannot resolve a destination set.
	permissive, err := policy.Compile(policy.Policy{Version: 1, Default: policy.Action{Kind: "deny"}, ApprovedGateways: []string{"hk-egress-01"}, Rules: []policy.Rule{{
		ID: "pinned", Effect: "allow", ComplianceRef: "approval/1", Scope: policy.Scope{Kind: "device", ID: "hk-server-02"},
		Match: policy.Matcher{Kind: "domain_suffix", Value: "*.corp.example"}, Action: policy.Action{Kind: "egress", Gateway: "hk-egress-01"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inv.Bind(permissive); !errors.Is(err, ErrNotCompiledAgainstInventory) {
		t.Errorf("a permissive compile: want ErrNotCompiledAgainstInventory, got %v", err)
	}
	compiled, err := policy.CompileWithInventory(selectionPolicy(), inv.PolicyInventory())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inv.Bind(compiled); err != nil {
		t.Fatalf("the policy of this version binds: %v", err)
	}
	// The same fleet with one grant less is another version.
	other := selectionFleet(t, func(f *File) { f.EgressGrants = f.EgressGrants[:2] })
	_, err = other.Bind(compiled)
	if !errors.Is(err, ErrInventoryChanged) || !strings.Contains(err.Error(), inv.Version()) || !strings.Contains(err.Error(), other.Version()) {
		t.Errorf("want ErrInventoryChanged naming both versions, got %v", err)
	}
	compiledAgain, err := policy.CompileWithInventory(selectionPolicy(), other.PolicyInventory())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Bind(compiledAgain); err != nil {
		t.Errorf("the policy compiled against the other version binds there: %v", err)
	}
}

// The version identifies the content of the inventory. The spelling of the file does not matter:
// an alias for a region, another order of the lists. Anything the compiler or the selector reads
// does, and so does anything else the record states.
func TestInventoryVersionIdentifiesTheContent(t *testing.T) {
	base := selectionFleet(t)
	if again := selectionFleet(t); again.Version() != base.Version() || base.PolicyInventory().Version != base.Version() {
		t.Errorf("the version must not change between two loads of one file: %q, %q", again.Version(), base.Version())
	}
	same := selectionFleet(t, func(f *File) {
		f.Devices[0].Region = "香港" // an alias of HK
		f.EgressGrants[0], f.EgressGrants[2] = f.EgressGrants[2], f.EgressGrants[0]
		f.DestinationSets[0], f.DestinationSets[1] = f.DestinationSets[1], f.DestinationSets[0]
	})
	if same.Version() != base.Version() {
		t.Errorf("the spelling of the file must not change the version: %q and %q", same.Version(), base.Version())
	}
	changes := map[string]func(*File){
		"a grant":                      func(f *File) { f.EgressGrants = f.EgressGrants[:2] },
		"a membership":                 func(f *File) { f.Devices[1].Groups = []string{"servers"} },
		"a role":                       func(f *File) { f.Devices[0].Roles = append(f.Devices[0].Roles, "RELAY") },
		"a gateway that is disabled":   func(f *File) { f.Devices[1].Egress.Enabled = false },
		"a gateway's address families": func(f *File) { f.Devices[2].Egress.SupportsIPv6 = true },
		"a gateway's accepted sets":    func(f *File) { f.Devices[2].Egress.DestinationSets = []string{"corp", "docs"} },
		"a destination of a set":       func(f *File) { f.DestinationSets[0].Matchers[0].Value = "docs.example.net" },
		"a confirmation of a set":      func(f *File) { f.DestinationSets[0].ComplianceRef = "approvals/destinations/other" },
		"a version of a set":           func(f *File) { f.DestinationSets[0].Version = 3 },
		"a group":                      func(f *File) { f.Groups = append(f.Groups, "builders") },
		"a device in another region":   func(f *File) { f.Devices[0].Region = "MY" },
	}
	for name, change := range changes {
		if inv := selectionFleet(t, change); inv.Version() == base.Version() {
			t.Errorf("%s: must change the version", name)
		}
	}
	if len(base.Version()) != 64 {
		t.Errorf("the version is a SHA-256 digest in hexadecimal: %q", base.Version())
	}
}
