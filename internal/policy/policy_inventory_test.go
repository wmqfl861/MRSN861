package policy

import (
	"reflect"
	"strings"
	"testing"
)

// A clone shares nothing with the inventory: the compiler hands copies to callers that may
// keep or change them.
func TestInventoryCloneIsIndependent(t *testing.T) {
	inv := testInventory()
	clone := inv.Clone()
	clone.Regions[0] = "changed"
	clone.Groups[0] = "changed"
	clone.Devices[0] = "changed"
	clone.EgressGateways[0] = "changed"
	if want := testInventory(); !reflect.DeepEqual(inv, want) {
		t.Errorf("changing the clone changed the inventory:\n got %+v\nwant %+v", *inv, *want)
	}
}

// Regression tests for CR-08 (unknown scope IDs) and the second half of CR-09
// (the inventory as the only source of approved egress gateways).

func testInventory() *Inventory {
	return &Inventory{
		Regions:        []string{"CN-MAINLAND", "HK", "MY", "US"},
		Groups:         []string{"servers"},
		Devices:        []string{"hk-server-02"},
		EgressGateways: []string{"hk-egress-01", "hk-egress-02"},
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

// A context that names something the inventory does not know would silently fall back to the
// broader scopes and report a decision as if it were valid.
func TestInventoryCheckContext(t *testing.T) {
	inv := testInventory()
	accepted := map[string]Context{
		"an empty context has no scope of any kind": {},
		"a known device, region and group":          {DeviceID: "hk-server-02", Region: "HK", Groups: []string{"servers"}},
		"a region code in lower case":               {Region: "hk"},
		"a region code in another spelling":         {DeviceID: "hk-server-02", Region: "cn-mainland"},
		"a known group without a device":            {Groups: []string{"servers"}},
	}
	for name, c := range accepted {
		if err := inv.CheckContext(c); err != nil {
			t.Errorf("%s: must be accepted: %v", name, err)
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
		"an unknown group among known ones": {Context{DeviceID: "hk-server-02", Region: "HK", Groups: []string{"servers", "builders"}}, `group "builders" is not in the inventory`},
		"a group ID in another case":        {Context{Groups: []string{"Servers"}}, `group "Servers" is not in the inventory`},
		"an empty group name":               {Context{Groups: []string{""}}, `group "" is not in the inventory`},
	}
	for name, tc := range rejected {
		if err := inv.CheckContext(tc.c); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.wantErr, err)
		}
	}
	var missing *Inventory
	if err := missing.CheckContext(Context{DeviceID: "hk-server-02"}); err == nil {
		t.Error("without an inventory nothing can be checked; the context must be rejected")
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
