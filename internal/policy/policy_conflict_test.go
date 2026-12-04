package policy

import (
	"reflect"
	"strings"
	"testing"
)

// ROUTING-AND-EGRESS §4 step 4 makes a conflict of two groups that share a device. Only two
// groups: a region and a group that share an ID are different scopes, the group wins by
// precedence, and the policy has to compile. The check used to look the two IDs up without
// looking at their kinds and refused such a policy.
func TestConflictThroughASharedDeviceIsBetweenTwoGroupsOnly(t *testing.T) {
	inv := testInventory()
	inv.Groups = append(inv.Groups, "HK") // a group named like a region code
	inv.Memberships["hk-server-02"] = Membership{Region: "HK", Groups: []string{"HK", "servers"}}
	rule := func(id string, scope Scope, gateway string) Rule {
		return Rule{ID: id, Effect: "allow", ComplianceRef: "approval/1", Scope: scope, Match: exampleSuffix, Action: Action{Kind: "egress", Gateway: gateway}}
	}
	region := rule("region-rule", Scope{Kind: "region", ID: "HK"}, "hk-egress-01")
	group := rule("group-rule", Scope{Kind: "group", ID: "servers"}, "hk-egress-02")
	device := rule("device-rule", Scope{Kind: "device", ID: "hk-server-02"}, "hk-egress-02")

	compiled, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{region, group}}, inv)
	if err != nil {
		t.Fatalf("a region rule and a group rule are not a conflict between groups: %v", err)
	}
	// Evaluation agrees: the group rule has the narrower scope and wins.
	d, err := compiled.Evaluate(Context{DeviceID: "hk-server-02"}, Destination{Domain: "x.example.com"})
	if err != nil || !reflect.DeepEqual(d.RuleIDs, []string{"group-rule"}) || d.Action.Gateway != "hk-egress-02" {
		t.Errorf("the group rule must win over the region rule, got %+v, %v", d, err)
	}
	// A device rule and a group rule that share an ID with a group of the device are different
	// scopes as well.
	if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{device, group}}, inv); err != nil {
		t.Errorf("a device rule and a group rule are not a conflict between groups: %v", err)
	}

	// Two groups of one device still conflict.
	otherGroup := rule("other-group-rule", Scope{Kind: "group", ID: "HK"}, "hk-egress-01")
	_, err = CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{otherGroup, group}}, inv)
	if want := "for a device in groups HK and servers"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("two groups of one device: want a conflict %q, got %v", want, err)
	}
}
