package policy

import (
	"reflect"
	"strings"
	"testing"
)

// Regression tests for CR-08 (unknown scope IDs) and the second half of CR-09
// (the inventory as the only source of approved egress gateways).

// testInventory is a small fleet: one server in two groups, one server in another region, and two
// egress gateways that are devices of the inventory like every other device.
func testInventory() *Inventory {
	return &Inventory{
		Regions:        []string{"CN-MAINLAND", "HK", "MY", "US"},
		Groups:         []string{"builders", "servers"},
		Devices:        []string{"cn-server-01", "hk-egress-01", "hk-egress-02", "hk-server-02"},
		EgressGateways: []string{"hk-egress-01", "hk-egress-02"},
		Memberships: map[string]Membership{
			"cn-server-01": {Region: "CN-MAINLAND", Groups: []string{"servers"}},
			"hk-egress-01": {Region: "HK"},
			"hk-egress-02": {Region: "HK"},
			"hk-server-02": {Region: "HK", Groups: []string{"builders", "servers"}},
		},
		// Both servers may use both gateways; neither gateway forwards to any destination set.
		EgressAuthorizations: map[string]map[string]bool{
			"cn-server-01": {"hk-egress-01": true, "hk-egress-02": true},
			"hk-server-02": {"hk-egress-01": true, "hk-egress-02": true},
		},
		GatewayDestinationSets: map[string][]string{"hk-egress-01": {}, "hk-egress-02": {}},
	}
}

// A clone shares nothing with the inventory: the compiler hands copies to callers that may
// keep or change them.
func TestInventoryCloneIsIndependent(t *testing.T) {
	inv := testInventory()
	clone := inv.Clone()
	clone.Regions[0] = "changed"
	clone.Groups[0] = "changed"
	clone.Devices[0] = "changed"
	clone.EgressGateways[0] = "changed"
	clone.Memberships["hk-server-02"].Groups[0] = "changed"
	clone.Memberships["extra"] = Membership{Region: "HK"}
	if want := testInventory(); !reflect.DeepEqual(inv, want) {
		t.Errorf("changing the clone changed the inventory:\n got %+v\nwant %+v", *inv, *want)
	}
	if clone := (*Inventory)(nil).Clone(); clone != nil {
		t.Errorf("the clone of a nil inventory is nil, got %+v", clone)
	}
}

// The inventory is only as strict as its membership data: without it a device could claim any
// region and any group, and two groups could conflict unnoticed. A device without a membership is
// therefore an invalid inventory, not a weaker check.
func TestCompileWithInventoryRejectsInconsistentMemberships(t *testing.T) {
	cases := map[string]struct {
		breakIt func(*Inventory)
		wantErr string
	}{
		"a device without a membership": {
			func(i *Inventory) { delete(i.Memberships, "hk-server-02") },
			`no membership for device "hk-server-02"`},
		"no memberships at all": {
			func(i *Inventory) { i.Memberships = nil },
			`no membership for device "cn-server-01"`},
		"a membership of an unknown device": {
			func(i *Inventory) { i.Memberships["ghost"] = Membership{Region: "HK"} },
			`membership for the unknown device "ghost"`},
		"a membership without a region": {
			func(i *Inventory) { i.Memberships["hk-server-02"] = Membership{Groups: []string{"servers"}} },
			`membership of device "hk-server-02": region "" is not in the inventory`},
		"a membership in a policy class": {
			func(i *Inventory) { i.Memberships["hk-server-02"] = Membership{Region: "HONG_KONG"} },
			`membership of device "hk-server-02": region "HONG_KONG" is not in the inventory`},
		"a membership in an unknown group": {
			func(i *Inventory) { i.Memberships["hk-server-02"] = Membership{Region: "HK", Groups: []string{"root"}} },
			`membership of device "hk-server-02": group "root" is not in the inventory`},
		"a membership that lists a group twice": {
			func(i *Inventory) {
				i.Memberships["hk-server-02"] = Membership{Region: "HK", Groups: []string{"servers", "servers"}}
			},
			`membership of device "hk-server-02" lists group "servers" more than once`},
		"a gateway that is not a device": {
			func(i *Inventory) { i.EgressGateways = append(i.EgressGateways, "us-egress-01") },
			`egress gateway "us-egress-01" is not a device`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			inv := testInventory()
			tc.breakIt(inv)
			_, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}}, inv)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestCompileWithInventoryRejectsUnknownScopeIDs(t *testing.T) {
	cases := []struct {
		name    string
		scope   Scope
		wantErr string
	}{
		{"a region code that exists nowhere", Scope{Kind: "region", ID: "HONGKONG-TYPO"}, `rule typo: region scope ID "HONGKONG-TYPO" is not in the inventory`},
		{"a policy class is not a region code", Scope{Kind: "region", ID: "MAINLAND_CHINA"}, `rule typo: region scope ID "MAINLAND_CHINA" is not in the inventory`},
		{"an unknown group", Scope{Kind: "group", ID: "server"}, `rule typo: group scope ID "server" is not in the inventory`},
		{"an unknown device", Scope{Kind: "device", ID: "hk-server-2"}, `rule typo: device scope ID "hk-server-2" is not in the inventory`},
		{"device IDs compare exactly", Scope{Kind: "device", ID: "HK-Server-02"}, `rule typo: device scope ID "HK-Server-02" is not in the inventory`},
		{"group IDs compare exactly", Scope{Kind: "group", ID: "Servers"}, `rule typo: group scope ID "Servers" is not in the inventory`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{{ID: "typo", Effect: "deny", Scope: tc.scope, Match: Matcher{Kind: "any"}}}}
			_, err := CompileWithInventory(p, testInventory())
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
	for name, scope := range map[string]Scope{
		"region codes compare case-insensitively": {Kind: "region", ID: "cn-mainland"},
		"the global scope needs no ID":            {Kind: "global"},
		"a known device":                          {Kind: "device", ID: "hk-server-02"},
		"a known group":                           {Kind: "group", ID: "servers"},
	} {
		p := Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{{ID: "r", Effect: "deny", Scope: scope, Match: Matcher{Kind: "any"}}}}
		if _, err := CompileWithInventory(p, testInventory()); err != nil {
			t.Errorf("%s: must compile: %v", name, err)
		}
	}
}

// Without an inventory there is nothing to check scope IDs against; the CLI therefore
// requires --regions together with --inventory.
func TestCompileWithoutInventoryDoesNotCheckScopeIDs(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{{ID: "typo", Effect: "deny", Scope: Scope{Kind: "region", ID: "HONGKONG-TYPO"}, Match: Matcher{Kind: "any"}}}}
	if _, err := Compile(p); err != nil {
		t.Fatalf("Compile keeps its behavior: %v", err)
	}
	if _, err := CompileWithInventory(p, nil); err == nil {
		t.Fatal("a nil inventory must not compile as strict")
	}
}

func TestCompileWithInventoryIsTheOnlySourceOfApprovedGateways(t *testing.T) {
	rule := func(gateway string) Rule {
		return Rule{ID: "r", Effect: "allow", ComplianceRef: "approval/1", Scope: Scope{Kind: "global"}, Match: exampleSuffix, Action: Action{Kind: "egress", Gateway: gateway}}
	}
	cases := []struct {
		name    string
		listed  []string
		gateway string
		wantErr string
	}{
		{"no list in the policy", nil, "hk-egress-01", ""},
		{"a subset of the inventory", []string{"hk-egress-01"}, "hk-egress-01", ""},
		{"a gateway of the inventory that the policy does not list", []string{"hk-egress-01"}, "hk-egress-02", ""},
		{"a listed gateway outside the inventory", []string{"hk-egress-01", "us-egress-01"}, "hk-egress-01", `approved gateway "us-egress-01" is not an egress gateway in the inventory`},
		{"a rule gateway outside the inventory", nil, "us-egress-01", `egress gateway "us-egress-01" is not approved`},
		{"a duplicate in the policy list", []string{"hk-egress-01", "hk-egress-01"}, "hk-egress-01", `invalid or duplicate gateway "hk-egress-01"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: tc.listed, Rules: []Rule{rule(tc.gateway)}}, testInventory())
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("must compile: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestCompileWithInventoryRejectsMalformedInventory(t *testing.T) {
	cases := map[string]func(*Inventory){
		"empty region":        func(i *Inventory) { i.Regions = append(i.Regions, "") },
		"whitespace around":   func(i *Inventory) { i.Devices = append(i.Devices, " hk-server-09") },
		"duplicate group":     func(i *Inventory) { i.Groups = append(i.Groups, "servers") },
		"duplicate device":    func(i *Inventory) { i.Devices = append(i.Devices, "hk-server-02") },
		"duplicate gateway":   func(i *Inventory) { i.EgressGateways = append(i.EgressGateways, "hk-egress-01") },
		"region code by case": func(i *Inventory) { i.Regions = append(i.Regions, "hk") },
	}
	for name, breakIt := range cases {
		inv := testInventory()
		breakIt(inv)
		p := Policy{Version: 1, Default: Action{Kind: "deny"}}
		if _, err := CompileWithInventory(p, inv); err == nil {
			t.Errorf("%s: want the inventory to be rejected", name)
		}
	}
}

// ResolveContext has two jobs. It rejects a context that names something the inventory does not
// know, which would silently fall back to the broader scopes and report a decision as if it were
// valid. And for a known device it returns the device's whole membership, so that an evaluation
// cannot skip the deny rules of a scope the caller left out.
func TestInventoryResolveContext(t *testing.T) {
	inv := testInventory()
	accepted := map[string]struct{ in, want Context }{
		"an empty context has no scope of any kind":     {Context{}, Context{}},
		"a known device, region and group":              {Context{DeviceID: "hk-server-02", Region: "HK", Groups: []string{"servers"}}, Context{DeviceID: "hk-server-02", Region: "HK", Groups: []string{"builders", "servers"}}},
		"a device with a region code in lower case":     {Context{DeviceID: "hk-server-02", Region: "hk"}, Context{DeviceID: "hk-server-02", Region: "HK", Groups: []string{"builders", "servers"}}},
		"a device without region and groups":            {Context{DeviceID: "hk-server-02"}, Context{DeviceID: "hk-server-02", Region: "HK", Groups: []string{"builders", "servers"}}},
		"a gateway is a device too":                     {Context{DeviceID: "hk-egress-01"}, Context{DeviceID: "hk-egress-01", Region: "HK"}},
		"a region code in lower case, without a device": {Context{Region: "hk"}, Context{Region: "hk"}},
		"a known group without a device":                {Context{Groups: []string{"servers"}}, Context{Groups: []string{"servers"}}},
	}
	for name, tc := range accepted {
		got, err := inv.ResolveContext(tc.in)
		if err != nil {
			t.Errorf("%s: must be accepted: %v", name, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, tc.want)
		}
	}
	rejected := map[string]struct {
		c       Context
		wantErr string
	}{
		"an unknown device":                 {Context{DeviceID: "hk-server-99", Region: "HK"}, `device "hk-server-99" is not in the inventory`},
		"a device ID in another case":       {Context{DeviceID: "HK-Server-02"}, `device "HK-Server-02" is not in the inventory`},
		"a region code that exists nowhere": {Context{Region: "HONGKONG-TYPO"}, `region "HONGKONG-TYPO" is not in the inventory`},
		"a policy class as the region":      {Context{Region: "HONG_KONG"}, `region "HONG_KONG" is not in the inventory`},
		"a region with a trailing blank":    {Context{Region: "HK "}, `region "HK " is not in the inventory`},
		"an unknown group among known ones": {Context{DeviceID: "hk-server-02", Region: "HK", Groups: []string{"servers", "root"}}, `group "root" is not in the inventory`},
		"a group ID in another case":        {Context{Groups: []string{"Servers"}}, `group "Servers" is not in the inventory`},
		"an empty group name":               {Context{Groups: []string{""}}, `group "" is not in the inventory`},
		"a device in a region it is not in": {Context{DeviceID: "hk-server-02", Region: "US"}, `device "hk-server-02" is in region HK, not "US"`},
		"a device in a group it is not in":  {Context{DeviceID: "hk-egress-01", Groups: []string{"servers"}}, `device "hk-egress-01" is not in group "servers"`},
		"a device with one wrong group":     {Context{DeviceID: "hk-server-02", Region: "HK", Groups: []string{"servers", "builders", "relays"}}, `group "relays" is not in the inventory`},
	}
	for name, tc := range rejected {
		if got, err := inv.ResolveContext(tc.c); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: want error containing %q, got %+v, %v", name, tc.wantErr, got, err)
		}
	}
	var missing *Inventory
	if _, err := missing.ResolveContext(Context{DeviceID: "hk-server-02"}); err == nil {
		t.Error("without an inventory nothing can be checked; the context must be rejected")
	}
	// A context is not changed by resolving another one, and the inventory is not changed either.
	c := Context{DeviceID: "hk-server-02"}
	resolved, err := inv.ResolveContext(c)
	if err != nil {
		t.Fatal(err)
	}
	resolved.Groups[0] = "changed"
	if c.Region != "" || c.Groups != nil || inv.Memberships["hk-server-02"].Groups[0] != "builders" {
		t.Errorf("resolving must not change the caller's context or the inventory: %+v, %+v", c, inv.Memberships["hk-server-02"])
	}
}

// ResolveContext also validates the inventory it is given. A caller that resolves a context
// without compiling a policy first must not get a decision from a membership that is inconsistent.
func TestResolveContextRejectsAnInconsistentInventory(t *testing.T) {
	inv := testInventory()
	delete(inv.Memberships, "hk-server-02")
	if _, err := inv.ResolveContext(Context{DeviceID: "hk-server-02"}); err == nil || !strings.Contains(err.Error(), `no membership for device "hk-server-02"`) {
		t.Errorf("want the inventory error, got %v", err)
	}
}

// The reason a context is completed: a context that leaves out the region or a group of its
// device would skip the deny rules of that scope, and the evaluation would answer where the
// device is in fact denied.
func TestEvaluationUsesTheWholeMembershipOfADevice(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "builders-deny", Effect: "deny", Scope: Scope{Kind: "group", ID: "builders"}, Match: Matcher{Kind: "domain_suffix", Value: "*.builders.example"}},
		{ID: "hk-deny", Effect: "deny", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "domain_suffix", Value: "*.hk.example"}},
		{ID: "us-deny", Effect: "deny", Scope: Scope{Kind: "region", ID: "US"}, Match: Matcher{Kind: "domain_suffix", Value: "*.us.example"}},
	}}
	compiled, err := CompileWithInventory(p, testInventory())
	if err != nil {
		t.Fatal(err)
	}
	// The caller names the device and nothing else.
	ctx, err := testInventory().ResolveContext(Context{DeviceID: "hk-server-02"})
	if err != nil {
		t.Fatal(err)
	}
	for domain, rule := range map[string]string{
		"a.builders.example": "builders-deny", // the group the caller did not name
		"host.hk.example":    "hk-deny",       // the region the caller did not name
	} {
		d, err := compiled.Evaluate(ctx, Destination{Domain: domain})
		if err != nil || d.Action.Kind != "deny" || !reflect.DeepEqual(d.RuleIDs, []string{rule}) {
			t.Errorf("%s: want a deny by %s, got %+v, %v", domain, rule, d, err)
		}
	}
	// A device in another region is not reached by the deny rules of HK.
	ctx, err = testInventory().ResolveContext(Context{DeviceID: "cn-server-01"})
	if err != nil {
		t.Fatal(err)
	}
	if d, err := compiled.Evaluate(ctx, Destination{Domain: "host.hk.example"}); err != nil || d.Action.Kind != "direct" {
		t.Errorf("cn-server-01 is not in HK: want the policy default, got %+v, %v", d, err)
	}
}

// ROUTING-AND-EGRESS §4 step 4: if a device belongs to multiple groups whose equal-precedence rules
// conflict, validation fails. With the memberships of the inventory that is decided at compile time.
func TestCompileWithInventoryRejectsConflictsBetweenGroupsOfADevice(t *testing.T) {
	egress := func(id, group, gateway string) Rule {
		return Rule{ID: id, Effect: "allow", ComplianceRef: "approval/1", Scope: Scope{Kind: "group", ID: group}, Match: exampleSuffix, Action: Action{Kind: "egress", Gateway: gateway}}
	}
	// ApprovedGateways is what the permissive compile approves; with an inventory it may only
	// name gateways the inventory has.
	p := Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"hk-egress-01", "hk-egress-02"}, Rules: []Rule{egress("a", "servers", "hk-egress-01"), egress("b", "builders", "hk-egress-02")}}
	_, err := CompileWithInventory(p, testInventory()) // hk-server-02 is in both groups
	want := `policy conflict: rules a and b select different actions for the same destinations for a device in groups servers and builders`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("want error containing %q, got %v", want, err)
	}

	inv := testInventory()
	// No device is in both groups any more: hk-server-02 leaves builders, and another device
	// that is granted the gateway of rule b takes its place there.
	inv.Memberships["hk-server-02"] = Membership{Region: "HK", Groups: []string{"servers"}}
	inv.Devices = append(inv.Devices, "my-builder-01")
	inv.Memberships["my-builder-01"] = Membership{Region: "MY", Groups: []string{"builders"}}
	inv.EgressAuthorizations["my-builder-01"] = map[string]bool{"hk-egress-02": true}
	if _, err := CompileWithInventory(p, inv); err != nil {
		t.Errorf("rules of two groups conflict only for a device that is in both: %v", err)
	}
	// Without an inventory there are no memberships; the conflict is then found at evaluation time.
	if _, err := Compile(p); err != nil {
		t.Errorf("permissive compile keeps its behavior: %v", err)
	}
	compiled, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compiled.Evaluate(Context{DeviceID: "hk-server-02", Groups: []string{"servers", "builders"}}, Destination{Domain: "x" + strings.TrimPrefix(exampleSuffix.Value, "*")}); err == nil {
		t.Error("at evaluation the two group rules must still disagree")
	}

	// Rules that cannot select the same destination do not conflict, whatever the device is in.
	p.Rules[1].Match = Matcher{Kind: "domain_suffix", Value: "*.other.example"}
	if _, err := CompileWithInventory(p, testInventory()); err != nil {
		t.Errorf("different matchers are not a conflict: %v", err)
	}
	// Equal actions are not a conflict either.
	p.Rules[1].Match = exampleSuffix
	p.Rules[1].Action = p.Rules[0].Action
	if _, err := CompileWithInventory(p, testInventory()); err != nil {
		t.Errorf("equal actions are not a conflict: %v", err)
	}
}

func TestCompileWithoutInventoryUsesThePolicyGatewayList(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
		{ID: "r", Effect: "allow", ComplianceRef: "approval/1", Scope: Scope{Kind: "global"}, Match: exampleSuffix, Action: Action{Kind: "egress", Gateway: "us"}},
	}}
	if _, err := Compile(p); err != nil {
		t.Fatalf("approved_gateways of the policy stays the source without an inventory: %v", err)
	}
	p.ApprovedGateways = []string{"us", "us"}
	if _, err := Compile(p); err == nil {
		t.Fatal("a duplicate approved gateway must stay rejected")
	}
}
