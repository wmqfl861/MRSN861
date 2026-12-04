package policy

import (
	"reflect"
	"strings"
	"testing"
)

// membershipPolicy has a deny rule for a group and one for a region. A context that names only
// the device does not reach either rule unless the context is completed from the membership.
func membershipPolicy() Policy {
	return Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "builders-deny", Effect: "deny", Scope: Scope{Kind: "group", ID: "builders"}, Match: Matcher{Kind: "domain_suffix", Value: "*.builders.example"}},
		{ID: "hk-deny", Effect: "deny", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "domain_suffix", Value: "*.hk.example"}},
	}}
}

// A strict compile carries the memberships it was compiled against, and evaluates every context
// against them. The CLI resolves the context itself before it evaluates, so its path was covered;
// a caller of the Go API alone could hand Evaluate a context of a device ID only, skip the deny
// rules of the device's groups and region, and get the policy default.
func TestStrictCompiledResolvesTheContextAtEvaluation(t *testing.T) {
	inv := testInventory()
	compiled, err := CompileWithInventory(membershipPolicy(), inv)
	if err != nil {
		t.Fatal(err)
	}
	for domain, rule := range map[string]string{
		"a.builders.example": "builders-deny", // the group the context did not name
		"host.hk.example":    "hk-deny",       // the region the context did not name
	} {
		d, err := compiled.Evaluate(Context{DeviceID: "hk-server-02"}, Destination{Domain: domain})
		if err != nil || d.Action.Kind != "deny" || !reflect.DeepEqual(d.RuleIDs, []string{rule}) {
			t.Errorf("%s: want a deny by %s, got %+v, %v", domain, rule, d, err)
		}
	}
	// A context that names something the inventory does not know is refused, not evaluated
	// against the global rules.
	rejected := map[string]struct {
		ctx     Context
		wantErr string
	}{
		"an unknown device":             {Context{DeviceID: "ghost", Region: "HK"}, `device "ghost" is not in the inventory`},
		"a region the device is not in": {Context{DeviceID: "hk-server-02", Region: "US"}, `device "hk-server-02" is in region HK, not "US"`},
		"a group the device is not in":  {Context{DeviceID: "hk-egress-01", Groups: []string{"servers"}}, `device "hk-egress-01" is not in group "servers"`},
		"an unknown group":              {Context{Region: "HK", Groups: []string{"root"}}, `group "root" is not in the inventory`},
	}
	for name, tc := range rejected {
		if d, err := compiled.Evaluate(tc.ctx, Destination{Domain: "x.example"}); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: want error containing %q, got %+v, %v", name, tc.wantErr, d, err)
		}
	}
	// A context without a device keeps its meaning: the scopes it names, and no others.
	if d, err := compiled.Evaluate(Context{Region: "HK"}, Destination{Domain: "host.hk.example"}); err != nil || d.Action.Kind != "deny" {
		t.Errorf("a context of a region only: want the region's deny, got %+v, %v", d, err)
	}

	// The compiled result keeps the inventory it was compiled against. A later change to the
	// caller's inventory does not reach it.
	inv.Memberships["hk-server-02"] = Membership{Region: "US", Groups: nil}
	if d, err := compiled.Evaluate(Context{DeviceID: "hk-server-02"}, Destination{Domain: "host.hk.example"}); err != nil || !reflect.DeepEqual(d.RuleIDs, []string{"hk-deny"}) {
		t.Errorf("after the inventory changed: want the deny of the compiled membership, got %+v, %v", d, err)
	}
}

// The permissive compile has no memberships. It keeps evaluating the context exactly as given:
// nothing is completed, and nothing is refused. A rule and a context that share an ID that no
// inventory knows then match each other.
func TestPermissiveCompiledEvaluatesTheContextAsGiven(t *testing.T) {
	compiled, err := Compile(membershipPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if d, err := compiled.Evaluate(Context{DeviceID: "hk-server-02"}, Destination{Domain: "a.builders.example"}); err != nil || d.Action.Kind != "direct" {
		t.Errorf("a device without its groups: want the policy default, got %+v, %v", d, err)
	}
	if d, err := compiled.Evaluate(Context{DeviceID: "ghost", Region: "HK", Groups: []string{"builders"}}, Destination{Domain: "a.builders.example"}); err != nil || !reflect.DeepEqual(d.RuleIDs, []string{"builders-deny"}) {
		t.Errorf("an unknown device that claims a group: the group's rule applies as written, got %+v, %v", d, err)
	}
}
