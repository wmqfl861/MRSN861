package policy

import (
	"reflect"
	"strings"
	"testing"
)

// Rules of one scope can tie: the same normalized matcher, the same action, one written as a
// destination set and one written out. The decision names both rules. It also has to name the
// set, whichever of the two rules sorts first by ID: without the tag, the egress selector refuses
// the request before it looks at any gateway.

func tiedRules(setID, explicitID string) []Rule {
	return []Rule{
		{ID: setID, Effect: "allow", Scope: Scope{Kind: "device", ID: "hk-server-02"}, Match: Matcher{Kind: "set", Value: "corp"}, Action: Action{Kind: "egress", Gateway: "hk-egress-01"}},
		{ID: explicitID, Effect: "allow", ComplianceRef: "approval/1", Scope: Scope{Kind: "device", ID: "hk-server-02"}, Match: Matcher{Kind: "domain_suffix", Value: "corp.example"}, Action: Action{Kind: "egress", Gateway: "hk-egress-01"}},
	}
}

func TestTiedRulesNameTheDestinationSetInEitherOrder(t *testing.T) {
	for name, tc := range map[string]struct {
		setID, explicitID string
		wantIDs           []string
	}{
		"the explicit rule sorts first": {"b-set", "a-explicit", []string{"a-explicit", "b-set"}},
		"the set rule sorts first":      {"a-set", "b-explicit", []string{"a-set", "b-explicit"}},
	} {
		compiled, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: tiedRules(tc.setID, tc.explicitID)}, setInventory())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		d, err := compiled.Evaluate(Context{DeviceID: "hk-server-02"}, Destination{Domain: "a.corp.example"})
		if err != nil || !reflect.DeepEqual(d.RuleIDs, tc.wantIDs) || d.DestinationSet != "corp" {
			t.Errorf("%s: want rules %v with the destination set named, got %+v, %v", name, tc.wantIDs, d, err)
		}
	}
}

// Two tied rules may match by different sets. The action is the same, and the compiler has
// checked that its gateways accept the set of each rule, so any of the sets is a tag the gateway
// takes. The decision names one, by a convention that does not depend on rule IDs: the smallest
// set ID.
func TestTiedSetRulesNameTheSmallestSet(t *testing.T) {
	inv := setInventory()
	inv.DestinationSets["acorp"] = DestinationSet{ComplianceRef: "approvals/destinations/acorp", Matchers: []Matcher{{Kind: "domain_suffix", Value: "*.corp.example"}}}
	inv.GatewayDestinationSets["hk-egress-01"] = []string{"corp", "acorp"}
	rule := func(id, set string) Rule {
		return Rule{ID: id, Effect: "allow", Scope: Scope{Kind: "device", ID: "hk-server-02"}, Match: Matcher{Kind: "set", Value: set}, Action: Action{Kind: "egress", Gateway: "hk-egress-01"}}
	}
	for name, rules := range map[string][]Rule{
		"the rule of the larger set sorts first":  {rule("a-via-corp", "corp"), rule("b-via-acorp", "acorp")},
		"the rule of the smaller set sorts first": {rule("a-via-acorp", "acorp"), rule("b-via-corp", "corp")},
	} {
		compiled, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: rules}, inv)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		d, err := compiled.Evaluate(Context{DeviceID: "hk-server-02"}, Destination{Domain: "a.corp.example"})
		if err != nil || len(d.RuleIDs) != 2 || d.DestinationSet != "acorp" {
			t.Errorf("%s: want both rules and the set acorp, got %+v, %v", name, d, err)
		}
	}
}

// The file inventory refuses any ID outside its charset, so a set cannot be called * there. An
// inventory built in Go is checked by the compiler alone, and it has to refuse the one name the
// egress selector rejects as a destination tag in every mode.
func TestAHandBuiltInventoryCannotNameASetWildcard(t *testing.T) {
	inv := setInventory()
	inv.DestinationSets["*"] = DestinationSet{ComplianceRef: "approval/1", Matchers: []Matcher{{Kind: "cidr", Value: "198.51.100.0/24"}}}
	inv.GatewayDestinationSets["hk-egress-01"] = []string{"corp", "*"}
	p := Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{{
		ID: "r", Effect: "allow", Scope: Scope{Kind: "device", ID: "hk-server-02"}, Match: Matcher{Kind: "set", Value: "*"}, Action: Action{Kind: "egress", Gateway: "hk-egress-01"},
	}}}
	_, err := CompileWithInventory(p, inv)
	if err == nil || !strings.Contains(err.Error(), `destination set ID "*" is reserved`) {
		t.Errorf("want the reserved set ID refused, got %v", err)
	}
	// A gateway that lists the reserved name is refused, because no set of that name exists.
	inv.DestinationSets = map[string]DestinationSet{"corp": setInventory().DestinationSets["corp"]}
	if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}}, inv); err == nil || !strings.Contains(err.Error(), `has gateway "hk-egress-01" accept the unknown destination set "*"`) {
		t.Errorf("a gateway that accepts the reserved name: want an error, got %v", err)
	}
	// With the gateway consistent again, a rule that matches by the reserved name is refused for
	// the rule. The check above must not be what makes this pass.
	inv.GatewayDestinationSets["hk-egress-01"] = []string{"corp"}
	r := Rule{ID: "r", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "set", Value: "*"}}
	if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{r}}, inv); err == nil || !strings.Contains(err.Error(), `rule r: destination set "*" is not in the inventory`) {
		t.Errorf("a rule that matches by the reserved name: want an error for the rule, got %v", err)
	}
}
