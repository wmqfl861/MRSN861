package policy

import (
	"reflect"
	"strings"
	"testing"
)

// ROUTING-AND-EGRESS §6: a source must be authorized to use a gateway, and the gateway must
// accept the destination. The inventory records both, so validation can decide it for the whole
// fleet. A rule that no device in its scope could ever use fails before it is deployed, instead
// of failing closed on every device at run time.

func egressRule(id string, scope Scope, match Matcher, action Action) Rule {
	return Rule{ID: id, Effect: "allow", ComplianceRef: "approval/1", Scope: scope, Match: match, Action: action}
}

func TestCompileWithInventoryRejectsEgressRulesNoDeviceCanUse(t *testing.T) {
	cases := map[string]struct {
		breakIt func(*Inventory)
		scope   Scope
		backup  string
		wantErr string
	}{
		"a device that is not granted the gateway": {
			nil, Scope{Kind: "device", ID: "hk-egress-01"}, "",
			`rule r: device "hk-egress-01" is not authorized to use egress gateway "hk-egress-01"`},
		"a device that is not granted the backup gateway": {
			func(i *Inventory) {
				i.EgressAuthorizations = map[string]map[string]bool{"hk-server-02": {"hk-egress-01": true}}
			},
			Scope{Kind: "device", ID: "hk-server-02"}, "hk-egress-02",
			`rule r: device "hk-server-02" is not authorized to use backup egress gateway "hk-egress-02"`},
		"a group with no granted member": {
			func(i *Inventory) {
				i.Memberships["hk-server-02"] = Membership{Region: "HK", Groups: []string{"servers"}}
			},
			Scope{Kind: "group", ID: "builders"}, "",
			`rule r: no device in group "builders" is authorized to use egress gateway "hk-egress-01"`},
		"a region with no device": {
			nil, Scope{Kind: "region", ID: "MY"}, "",
			`rule r: no device in region MY is authorized to use egress gateway "hk-egress-01"`},
		"a region whose devices are not granted": {
			func(i *Inventory) {
				i.EgressAuthorizations = map[string]map[string]bool{"hk-server-02": {"hk-egress-01": true}}
			},
			Scope{Kind: "region", ID: "CN-MAINLAND"}, "",
			`rule r: no device in region CN-MAINLAND is authorized to use egress gateway "hk-egress-01"`},
		"a region that names the gateway in lower case": {
			func(i *Inventory) {
				i.EgressAuthorizations = map[string]map[string]bool{"hk-server-02": {"hk-egress-01": true}}
			},
			Scope{Kind: "region", ID: "cn-mainland"}, "",
			`rule r: no device in region cn-mainland is authorized to use egress gateway "hk-egress-01"`},
		"a fleet without grants": {
			func(i *Inventory) { i.EgressAuthorizations = nil },
			Scope{Kind: "global"}, "",
			`rule r: no device is authorized to use egress gateway "hk-egress-01"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			inv := testInventory()
			if tc.breakIt != nil {
				tc.breakIt(inv)
			}
			action := Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: tc.backup}
			p := Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{egressRule("r", tc.scope, exampleSuffix, action)}}
			_, err := CompileWithInventory(p, inv)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}

	// A rule is usable when at least one device of its scope is granted the gateway, primary
	// and backup alike. The devices that are not granted fail closed when they are selected.
	withBackup := Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: "hk-egress-02"}
	for name, scope := range map[string]Scope{
		"a granted device":                 {Kind: "device", ID: "hk-server-02"},
		"a group with one granted member":  {Kind: "group", ID: "builders"},
		"a region with one granted device": {Kind: "region", ID: "HK"},
		"the whole fleet":                  {Kind: "global"},
	} {
		p := Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{egressRule("r", scope, exampleSuffix, withBackup)}}
		if _, err := CompileWithInventory(p, testInventory()); err != nil {
			t.Errorf("%s: must compile: %v", name, err)
		}
	}
	// A policy without egress rules needs no grant.
	plain := Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{{ID: "r", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "any"}}}}
	inv := testInventory()
	inv.EgressAuthorizations = nil
	if _, err := CompileWithInventory(plain, inv); err != nil {
		t.Errorf("without egress rules: %v", err)
	}
	// Without an inventory there is nothing to check the grants against; the policy's gateway
	// list stays the only condition, as before.
	via := Action{Kind: "egress", Gateway: "hk-egress-01"}
	permissive := Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"hk-egress-01"}, Rules: []Rule{egressRule("r", Scope{Kind: "device", ID: "anyone"}, exampleSuffix, via)}}
	if _, err := Compile(permissive); err != nil {
		t.Errorf("permissive compile keeps its behavior: %v", err)
	}
}

// A gateway forwards only the destination sets it accepts. A rule that matches by set therefore
// needs a gateway that accepts that set, or no device could ever use the rule. A rule with
// explicit matchers names no set; its matchers are not compared with the gateway's sets.
func TestCompileWithInventoryRejectsAGatewayThatDoesNotAcceptTheSet(t *testing.T) {
	inv := setInventory()
	inv.DestinationSets["other"] = DestinationSet{ComplianceRef: "approval/3", Matchers: []Matcher{{Kind: "domain_suffix", Value: "*.other.example"}}}
	inv.GatewayDestinationSets = map[string][]string{"hk-egress-01": {"corp"}, "hk-egress-02": {"other"}}
	p := Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{setRule("via-corp")}}
	// Primary and backup are both checked, and each is named.
	p.Rules[0].Action = Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: "hk-egress-02"}
	if _, err := CompileWithInventory(p, inv); err == nil || !strings.Contains(err.Error(), `rule via-corp: backup egress gateway "hk-egress-02" does not accept destination set "corp"`) {
		t.Errorf("the backup gateway must accept the set, got %v", err)
	}
	p.Rules[0].Action = Action{Kind: "egress", Gateway: "hk-egress-02", BackupGateway: "hk-egress-01"}
	if _, err := CompileWithInventory(p, inv); err == nil || !strings.Contains(err.Error(), `rule via-corp: egress gateway "hk-egress-02" does not accept destination set "corp"`) {
		t.Errorf("the primary gateway must accept the set, got %v", err)
	}
	// A gateway with more sets than the rule uses accepts the rule.
	inv.GatewayDestinationSets["hk-egress-02"] = []string{"corp", "other"}
	if _, err := CompileWithInventory(p, inv); err != nil {
		t.Errorf("both gateways accept the set: %v", err)
	}
	// An explicit matcher is not compared with the sets of the gateway.
	inv.GatewayDestinationSets = map[string][]string{"hk-egress-01": {"corp"}}
	explicit := egressRule("explicit", Scope{Kind: "device", ID: "hk-server-02"}, Matcher{Kind: "domain_suffix", Value: "*.elsewhere.example"}, Action{Kind: "egress", Gateway: "hk-egress-02"})
	if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{explicit}}, inv); err != nil {
		t.Errorf("an explicit matcher names no set: %v", err)
	}
}

func TestCompileWithInventoryRejectsAnInconsistentEgressGraph(t *testing.T) {
	cases := map[string]struct {
		breakIt func(*Inventory)
		wantErr string
	}{
		"a grant for an unknown device": {
			func(i *Inventory) { i.EgressAuthorizations["ghost"] = map[string]bool{"hk-egress-01": true} },
			`authorizes the unknown device "ghost"`},
		"a grant for a gateway that is not one": {
			func(i *Inventory) { i.EgressAuthorizations["hk-server-02"]["hk-server-02"] = true },
			`authorizes device "hk-server-02" to use "hk-server-02", which is not an egress gateway`},
		"a grant that is false": {
			func(i *Inventory) { i.EgressAuthorizations["hk-server-02"]["hk-egress-01"] = false },
			`a disabled grant from "hk-server-02" to "hk-egress-01": remove a grant instead of disabling it`},
		"a device granted as its own gateway": {
			func(i *Inventory) { i.EgressAuthorizations["hk-egress-01"] = map[string]bool{"hk-egress-01": true} },
			`authorizes device "hk-egress-01" to be its own egress gateway`},
		"sets of a gateway that is not one": {
			func(i *Inventory) { i.GatewayDestinationSets["hk-server-02"] = []string{"corp"} },
			`lists destination sets for "hk-server-02", which is not an egress gateway`},
		"an unknown set of a gateway": {
			func(i *Inventory) { i.GatewayDestinationSets["hk-egress-01"] = []string{"nope"} },
			`has gateway "hk-egress-01" accept the unknown destination set "nope"`},
		"a set a gateway accepts twice": {
			func(i *Inventory) { i.GatewayDestinationSets["hk-egress-02"] = []string{"corp", "corp"} },
			`has gateway "hk-egress-02" accept destination set "corp" more than once`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			inv := setInventory()
			tc.breakIt(inv)
			// No rule has to use the grant or the gateway: an inconsistent inventory is invalid.
			if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}}, inv); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
	// A gateway that accepts nothing is consistent.
	inv := testInventory()
	inv.GatewayDestinationSets = map[string][]string{"hk-egress-01": {}, "hk-egress-02": nil}
	if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}}, inv); err != nil {
		t.Errorf("a gateway without sets: %v", err)
	}
}

// A scoped default is an egress rule too: a bare any rule with an egress action is checked like
// any other, and so is a rule of the global scope.
func TestCompileWithInventoryChecksScopedDefaults(t *testing.T) {
	scopedDefault := func(scope Scope) Policy {
		return Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{{
			ID: "default-egress", Effect: "allow", ComplianceRef: "approval/1", Scope: scope, Match: Matcher{Kind: "any"},
			Action: Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: "hk-egress-02"},
		}}}
	}
	_, err := CompileWithInventory(scopedDefault(Scope{Kind: "device", ID: "hk-egress-01"}), testInventory())
	if want := `rule default-egress: device "hk-egress-01" is not authorized to use egress gateway "hk-egress-01"`; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("want error containing %q, got %v", want, err)
	}
	// The gateways that are not granted anywhere cannot be the default of the whole fleet.
	inv := testInventory()
	inv.EgressAuthorizations = map[string]map[string]bool{"hk-server-02": {"hk-egress-01": true}}
	_, err = CompileWithInventory(scopedDefault(Scope{Kind: "global"}), inv)
	if want := `rule default-egress: no device is authorized to use backup egress gateway "hk-egress-02"`; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("want error containing %q, got %v", want, err)
	}
	// A device that is granted both gateways may have the scoped default.
	if _, err := CompileWithInventory(scopedDefault(Scope{Kind: "device", ID: "hk-server-02"}), testInventory()); err != nil {
		t.Errorf("a granted device: %v", err)
	}
}

// The gateways of a rule are not devices that can use it. A gateway never uses itself, and a
// rule with a backup is used in FIXED mode, where the selector refuses a source that is one of the
// configured gateways. Counting them let a backup that only the primary gateway is granted pass
// validation: nobody could have used that backup path.
func TestTheGatewaysOfARuleAreNotDevicesThatCanUseIt(t *testing.T) {
	rule := func(scope Scope) Policy {
		return Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{egressRule("r", scope, exampleSuffix, Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: "hk-egress-02"})}}
	}
	cases := map[string]struct {
		grants  map[string]map[string]bool
		wantErr string
	}{
		"a backup only the primary gateway is granted": {
			map[string]map[string]bool{"hk-server-02": {"hk-egress-01": true}, "hk-egress-01": {"hk-egress-02": true}},
			`rule r: no device in group "servers" is authorized to use backup egress gateway "hk-egress-02"`},
		"a primary only the backup gateway is granted": {
			map[string]map[string]bool{"hk-egress-02": {"hk-egress-01": true}, "hk-server-02": {"hk-egress-02": true}},
			`rule r: no device in group "servers" is authorized to use egress gateway "hk-egress-01"`},
	}
	for name, tc := range cases {
		// Both gateways are members of the group, so only their being the rule's own gateways
		// can keep them from counting.
		inv := testInventory()
		inv.Memberships["hk-egress-01"] = Membership{Region: "HK", Groups: []string{"servers"}}
		inv.Memberships["hk-egress-02"] = Membership{Region: "HK", Groups: []string{"servers"}}
		inv.EgressAuthorizations = tc.grants
		if _, err := CompileWithInventory(rule(Scope{Kind: "group", ID: "servers"}), inv); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.wantErr, err)
		}
	}
	// A device of the scope that is granted both gateways makes the rule usable. The primary
	// and the backup may be satisfied by different devices.
	inv := testInventory()
	inv.EgressAuthorizations = map[string]map[string]bool{
		"cn-server-01": {"hk-egress-01": true},
		"hk-server-02": {"hk-egress-02": true},
	}
	if _, err := CompileWithInventory(rule(Scope{Kind: "group", ID: "servers"}), inv); err != nil {
		t.Errorf("two devices that together are granted both gateways: %v", err)
	}
}

func TestInventoryCloneCopiesTheEgressGraph(t *testing.T) {
	inv := setInventory()
	clone := inv.Clone()
	clone.EgressAuthorizations["hk-server-02"]["hk-egress-01"] = false
	delete(clone.EgressAuthorizations, "hk-server-02")
	clone.GatewayDestinationSets["hk-egress-01"][0] = "changed"
	if want := setInventory(); !reflect.DeepEqual(inv.EgressAuthorizations, want.EgressAuthorizations) || !reflect.DeepEqual(inv.GatewayDestinationSets, want.GatewayDestinationSets) {
		t.Errorf("changing the clone changed the inventory:\n got %+v, %+v\nwant %+v, %+v", inv.EgressAuthorizations, inv.GatewayDestinationSets, want.EgressAuthorizations, want.GatewayDestinationSets)
	}
}
