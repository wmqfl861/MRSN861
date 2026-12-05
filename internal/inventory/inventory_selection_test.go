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
// both carry traffic, and with a second ordinary server that is granted the same primary. Both
// servers are ordinary devices: neither is a gateway.
func selectionFleet(t *testing.T, change ...func(*File)) *Inventory {
	t.Helper()
	return fleetWith(t, func(f *File) {
		f.Devices[2].Egress.Enabled = true // hk-egress-02
		f.Devices = append(f.Devices, Device{ID: "my-server-01", Region: "MY", Roles: []string{"PEER"}})
		f.EgressGrants = append(f.EgressGrants, Grant{Source: "my-server-01", Gateway: "hk-egress-01"})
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

// The binding evaluates for the device passed to it and names that same device as the source of
// the request. The rule is scoped to hk-server-02. Another ordinary server that is granted the
// same primary gets its own decision for the same destination: the rule does not reach it, and
// there is no request to build.
func TestBindingEvaluatesForTheDeviceThatUsesTheRequest(t *testing.T) {
	inv := selectionFleet(t)
	b, err := inv.Compile(selectionPolicy())
	if err != nil {
		t.Fatalf("Compile: %v", err)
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
	if _, fresh, err := b.Request("hk-server-02", inSet); err != nil || fresh == nil || !fresh.GatewayAuthorizations["hk-server-02"]["hk-egress-01"] || fresh.Candidates[0].AllowedDestinations[0] != "corp" {
		t.Errorf("the next request is made from the inventory again, not from the changed one: %+v, %v", fresh, err)
	}

	// The other ordinary server is granted the same primary. Its decision for the same
	// destination is the policy default, and there is no request to build.
	d, req, err = b.Request("my-server-01", inSet)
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

// The binding compiles the private view of the inventory. A view that the inventory hands out is
// a copy, and whatever a caller changes in it does not reach the binding: a destination that
// exists only in a changed copy is not in the set as far as the binding is concerned.
func TestCompileBindsThePolicyToTheInventoryOfThePrivateView(t *testing.T) {
	inv := selectionFleet(t)
	view := inv.PolicyInventory()
	set := view.DestinationSets["corp"]
	set.Matchers = append(set.Matchers, policy.Matcher{Kind: "cidr", Value: "198.51.100.0/24"})
	view.DestinationSets["corp"] = set
	copyOnly := policy.Destination{IP: "198.51.100.1"}
	changed, err := policy.CompileWithInventory(selectionPolicy(), view)
	if err != nil {
		t.Fatalf("the changed copy compiles on its own: %v", err)
	}
	// Through the changed copy the destination is in the set. That is what makes the next
	// assertion mean something.
	if d, err := changed.Evaluate(policy.Context{DeviceID: "hk-server-02"}, copyOnly); err != nil || d.Action.Kind != "egress" || d.DestinationSet != "corp" {
		t.Fatalf("through the changed copy: want egress by the set, got %+v, %v", d, err)
	}
	b, err := inv.Compile(selectionPolicy())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	d, req, err := b.Request("hk-server-02", copyOnly)
	if err != nil || req != nil || d.Action.Kind != "deny" {
		t.Errorf("a destination of a changed copy only: want the policy default and no request, got %+v, %v, err %v", d, req, err)
	}
}

// A decision that no gateway can be told to carry is not bound. The tag of a request is the
// destination set a winning rule matched by. A rule with explicit matchers names none, and
// neither does a bare any rule with an egress action. The decision is returned with the error.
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
		b, err := inv.Compile(p)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		d, req, err := b.Request("hk-server-02", policy.Destination{Domain: "a.corp.example"})
		if !errors.Is(err, ErrNoDestinationTag) || req != nil || d.Action.Kind != "egress" || !reflect.DeepEqual(d.RuleIDs, []string{"r"}) {
			t.Errorf("%s: want the decision, no request and ErrNoDestinationTag, got %+v, %v, %v", name, d, req, err)
		}
	}
}

// The modes of the request are the modes of the action, not the defaults. A rule that declares
// FAIL_OPEN and TUNNEL reaches the selector that way, and the address family of a destination
// given as an IP literal is taken from the literal.
func TestBindingCarriesTheModesOfTheAction(t *testing.T) {
	inv := selectionFleet(t, func(f *File) { f.Devices[1].Egress.SupportsIPv6 = true }) // the primary carries IPv6
	p := selectionPolicy()
	p.Rules[0].Action.FailureMode, p.Rules[0].Action.IPv6Mode = "FAIL_OPEN", "TUNNEL"
	b, err := inv.Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	request := func(dest policy.Destination) *egress.Request {
		t.Helper()
		_, req, err := b.Request("hk-server-02", dest)
		if err != nil || req == nil {
			t.Fatalf("%+v: want a request, got %+v, %v", dest, req, err)
		}
		return req
	}
	req := request(policy.Destination{IP: "203.0.113.8"})
	if req.FailureMode != egress.FailOpen || req.IPv6Mode != egress.IPv6Tunnel || req.IsIPv6 {
		t.Errorf("want FAIL_OPEN, TUNNEL and IPv4 for an IPv4 literal, got %+v", req)
	}
	observe(req)
	if got, err := egress.Select(*req); err != nil || got.Path != "EGRESS" {
		t.Errorf("an IPv4 destination through the gateways: want EGRESS, got %+v, %v", got, err)
	}
	// An IPv6 literal is an IPv6 destination: the request says so, and the rule's TUNNEL mode
	// keeps it on a gateway that carries IPv6, or fails. It never becomes a direct path, not
	// with FAIL_OPEN and the permission to go direct.
	req = request(policy.Destination{Domain: "a.corp.example", IP: "2001:db8::1"})
	if !req.IsIPv6 || req.IPv6Mode != egress.IPv6Tunnel {
		t.Errorf("an IPv6 literal: want IsIPv6 and TUNNEL, got %+v", req)
	}
	observe(req)
	req.DirectAllowed = true
	if got, err := egress.Select(*req); err != nil || got.Path != "EGRESS" || got.GatewayID != "hk-egress-01" {
		t.Errorf("IPv6 in TUNNEL mode: want the gateway that carries IPv6, got %+v, %v", got, err)
	}
	req.Candidates[0].Healthy = false // the only gateway that carries IPv6 fails
	if got, err := egress.Select(*req); !errors.Is(err, egress.ErrNoEligibleGateway) {
		t.Errorf("IPv6 in TUNNEL mode without a gateway: want an error and no direct path, got %+v, %v", got, err)
	}
}

// A destination given only as a DNS name has no address family here. The request leaves IsIPv6
// for the caller, who knows the address the connection goes to.
func TestBindingLeavesTheFamilyOfANameToTheCaller(t *testing.T) {
	inv := selectionFleet(t)
	b, err := inv.Compile(selectionPolicy())
	if err != nil {
		t.Fatal(err)
	}
	_, req, err := b.Request("hk-server-02", policy.Destination{Domain: "a.corp.example"})
	if err != nil || req == nil || req.IsIPv6 {
		t.Errorf("a name only: want a request without an address family, got %+v, %v", req, err)
	}
}

// The compiler does not count the gateways of a rule as devices that can use it, because the
// selector refuses, once the request reaches the selection of a gateway, a FIXED request whose
// source is one of the configured gateways. The rule is scoped to the region that the primary
// gateway shares with the ordinary server: only its being the rule's own gateway keeps the
// primary from counting as a user of the backup. A backup that only the primary gateway is
// granted is refused before anything can be bound.
func TestTheGatewaysOfARuleAreNotTheDevicesThatUseIt(t *testing.T) {
	inv := selectionFleet(t, func(f *File) {
		f.EgressGrants = []Grant{{Source: "hk-server-02", Gateway: "hk-egress-01"}, {Source: "hk-egress-01", Gateway: "hk-egress-02"}}
	})
	p := selectionPolicy()
	p.Rules[0].Scope = policy.Scope{Kind: "region", ID: "HK"}
	_, err := inv.Compile(p)
	if err == nil || !strings.Contains(err.Error(), `rule pinned: no device in region HK is authorized to use backup egress gateway "hk-egress-02"`) {
		t.Fatalf("want the backup to be reported, got %v", err)
	}
}

// A binding keeps what it was made from. A request it returned before a change of the inventory
// keeps the grants of its binding. A request it builds after the change is made from the same
// inventory as before, also when the reload assigns the new inventory over the old object. Who
// reloads the inventory compiles a new binding and retires the old one.
//
// The reload changes two things, so that a gateway state read from the wrong generation and a
// grant read from the wrong generation are told apart: it disables the primary gateway, and it
// revokes a grant that the rule does not depend on, that of my-server-01 to the primary.
func TestABindingKeepsWhatItWasMadeFrom(t *testing.T) {
	inv := selectionFleet(t)
	old, err := inv.Compile(selectionPolicy())
	if err != nil {
		t.Fatal(err)
	}
	inSet := policy.Destination{Domain: "a.corp.example"}
	_, before, err := old.Request("hk-server-02", inSet)
	if err != nil || before == nil {
		t.Fatalf("want a request, got %+v, %v", before, err)
	}
	observe(before)
	revoked := func(req *egress.Request) bool {
		return req.GatewayAuthorizations["my-server-01"]["hk-egress-01"]
	}

	// The reload disables the primary gateway, revokes a grant, and assigns the new inventory
	// over the old object.
	reloaded := selectionFleet(t, func(f *File) {
		f.Devices[1].Egress.Enabled = false
		var kept []Grant
		for _, g := range f.EgressGrants {
			if g != (Grant{Source: "my-server-01", Gateway: "hk-egress-01"}) {
				kept = append(kept, g)
			}
		}
		f.EgressGrants = kept
	})
	*inv = *reloaded

	// The request returned before the reload still selects the primary, with the grants it was
	// made with.
	if got, err := egress.Select(*before); err != nil || got.GatewayID != "hk-egress-01" {
		t.Errorf("a request returned before the reload: want the primary, got %+v, %v", got, err)
	}
	if !revoked(before) {
		t.Error("a request returned before the reload keeps the grant it was made with")
	}
	// A request the old binding builds after the reload is made from what the binding was made
	// from, not from the reloaded inventory: neither its gateway states nor its grants.
	_, fresh, err := old.Request("hk-server-02", inSet)
	if err != nil || fresh == nil {
		t.Fatalf("want a request, got %+v, %v", fresh, err)
	}
	observe(fresh)
	if got, err := egress.Select(*fresh); err != nil || got.GatewayID != "hk-egress-01" {
		t.Errorf("after an in-place reload: the old binding must still be made from its own inventory, got %+v, %v", got, err)
	}
	if !revoked(fresh) {
		t.Error("a request the old binding builds after the reload keeps the grant of the inventory it was made from")
	}
	// A binding compiled after the reload is made from the reloaded inventory: the primary is
	// disabled there, the backup carries the traffic, and the grant is gone.
	newer, err := inv.Compile(selectionPolicy())
	if err != nil {
		t.Fatal(err)
	}
	_, req, err := newer.Request("hk-server-02", inSet)
	if err != nil || req == nil {
		t.Fatalf("want a request, got %+v, %v", req, err)
	}
	observe(req)
	if got, err := egress.Select(*req); err != nil || got.GatewayID != "hk-egress-02" {
		t.Errorf("a binding of the reloaded inventory: want the backup, got %+v, %v", got, err)
	}
	if revoked(req) {
		t.Error("a binding of the reloaded inventory must not carry the revoked grant")
	}
}
