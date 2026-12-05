package policy

import (
	"strings"
	"testing"
)

// Regression tests for the compile-time checks of the independent code review
// (CR-07 static conflicts, CR-23 suffix rules).

func scoped(id, scopeKind, scopeID string, m Matcher, gateway string) Rule {
	return Rule{ID: id, Effect: "allow", ComplianceRef: "approval/test", Scope: Scope{Kind: scopeKind, ID: scopeID}, Match: m, Action: egress(gateway)}
}

var exampleSuffix = Matcher{Kind: "domain_suffix", Value: "*.example.com"}

func TestCompileRejectsSameScopeConflict(t *testing.T) {
	cases := []struct {
		name string
		a, b Rule
	}{
		{"same region, same suffix, different gateway",
			scoped("a", "region", "HK", exampleSuffix, "us"), scoped("b", "region", "HK", exampleSuffix, "jp")},
		{"region codes compare case-insensitively",
			scoped("a", "region", "HK", exampleSuffix, "us"), scoped("b", "region", "hk", exampleSuffix, "jp")},
		{"same device",
			scoped("a", "device", "hk-07", exampleSuffix, "us"), scoped("b", "device", "hk-07", exampleSuffix, "jp")},
		{"same group",
			scoped("a", "group", "servers", exampleSuffix, "us"), scoped("b", "group", "servers", exampleSuffix, "jp")},
		{"same global scope",
			scoped("a", "global", "", exampleSuffix, "us"), scoped("b", "global", "", exampleSuffix, "jp")},
		{"same CIDR once masked",
			scoped("a", "region", "HK", Matcher{Kind: "cidr", Value: "10.0.0.0/8"}, "us"),
			scoped("b", "region", "HK", Matcher{Kind: "cidr", Value: "10.1.2.3/8"}, "jp")},
		{"a predicate does not make a rule more specific",
			scoped("a", "region", "HK", exampleSuffix, "us"),
			scoped("b", "region", "HK", Matcher{Kind: "domain_suffix", Value: "*.example.com", Protocol: "tcp"}, "jp")},
		{"overlapping predicates",
			scoped("a", "region", "HK", Matcher{Kind: "cidr", Value: "10.0.0.0/8", Protocol: "tcp"}, "us"),
			scoped("b", "region", "HK", Matcher{Kind: "cidr", Value: "10.0.0.0/8", Protocol: "tcp", Port: 443}, "jp")},
		{"two bare any rules",
			scoped("a", "device", "hk-07", Matcher{Kind: "any"}, "us"), scoped("b", "device", "hk-07", Matcher{Kind: "any"}, "jp")},
		{"two predicated any rules with overlapping predicates",
			scoped("a", "region", "HK", Matcher{Kind: "any", Protocol: "tcp"}, "us"),
			scoped("b", "region", "HK", Matcher{Kind: "any", Protocol: "tcp", Port: 443}, "jp")},
		{"egress against direct",
			scoped("a", "region", "HK", exampleSuffix, "us"), Rule{ID: "b", Effect: "allow", Scope: Scope{Kind: "region", ID: "HK"}, Match: exampleSuffix, Action: Action{Kind: "direct"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{tc.a, tc.b}})
			if err == nil || !strings.Contains(err.Error(), "policy conflict") || !strings.Contains(err.Error(), "a and b") {
				t.Fatalf("want a compile-time policy conflict naming rules a and b, got %v", err)
			}
		})
	}
}

func TestCompileAcceptsRulesThatNeverCompete(t *testing.T) {
	cases := []struct {
		name string
		a, b Rule
	}{
		{"different scopes",
			scoped("a", "region", "HK", exampleSuffix, "us"), scoped("b", "device", "hk-07", exampleSuffix, "jp")},
		{"different regions",
			scoped("a", "region", "HK", exampleSuffix, "us"), scoped("b", "region", "US", exampleSuffix, "jp")},
		{"different groups: only a device inventory can tell whether they ever meet",
			scoped("a", "group", "servers", exampleSuffix, "us"), scoped("b", "group", "builders", exampleSuffix, "jp")},
		{"the same action",
			scoped("a", "region", "HK", exampleSuffix, "us"), scoped("b", "region", "HK", exampleSuffix, "us")},
		{"disjoint protocols",
			scoped("a", "region", "HK", Matcher{Kind: "any", Protocol: "tcp"}, "us"),
			scoped("b", "region", "HK", Matcher{Kind: "any", Protocol: "udp"}, "jp")},
		{"disjoint ports",
			scoped("a", "region", "HK", Matcher{Kind: "any", Protocol: "tcp", Port: 80}, "us"),
			scoped("b", "region", "HK", Matcher{Kind: "any", Protocol: "tcp", Port: 443}, "jp")},
		{"a bare any is the scoped default and a predicated any a destination rule",
			scoped("a", "region", "HK", Matcher{Kind: "any"}, "us"),
			scoped("b", "region", "HK", Matcher{Kind: "any", Protocol: "tcp", Port: 443}, "jp")},
		{"a deny wins over an allow without a conflict",
			Rule{ID: "a", Effect: "deny", Scope: Scope{Kind: "global"}, Match: exampleSuffix},
			scoped("b", "global", "", exampleSuffix, "us")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{tc.a, tc.b}}); err != nil {
				t.Fatalf("must compile: %v", err)
			}
		})
	}
}

func TestEvaluateReportsConflictBetweenGroups(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{
		scoped("servers-rule", "group", "servers", exampleSuffix, "us"),
		scoped("builders-rule", "group", "builders", exampleSuffix, "jp"),
	}})
	destination := Destination{Domain: "api.example.com"}
	if got, err := c.Evaluate(Context{DeviceID: "d", Groups: []string{"servers"}}, destination); err != nil || got.Action.Gateway != "us" {
		t.Fatalf("a device in one group has no conflict: %+v (err=%v)", got, err)
	}
	if got, err := c.Evaluate(Context{DeviceID: "d", Groups: []string{"builders"}}, destination); err != nil || got.Action.Gateway != "jp" {
		t.Fatalf("a device in the other group has no conflict either: %+v (err=%v)", got, err)
	}
	if got, err := c.Evaluate(Context{DeviceID: "d", Groups: []string{"servers", "builders"}}, destination); err == nil || !strings.Contains(err.Error(), "policy conflict") {
		t.Fatalf("a device in both groups must get a conflict error, got %+v (err=%v)", got, err)
	}
}

func TestCompileRejectsAddressLiteralsInExactDomainRules(t *testing.T) {
	for _, value := range []string{"192.0.2.7", " 192.0.2.7. ", "192.0.2.007", "2001:db8::7", "::ffff:192.0.2.7"} {
		_, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{
			{ID: "fixture", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "domain_exact", Value: value}},
		}})
		if err == nil || !strings.Contains(err.Error(), "use a CIDR matcher") {
			t.Errorf("exact domain %q: want an error directing the caller to CIDR, got %v", value, err)
		}
	}
}

func TestCompileRejectsSuffixWithASingleLabel(t *testing.T) {
	for _, value := range []string{"*.com", "com", "*.cn", "*.internal", "*.COM."} {
		_, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
			scoped("tld-wide", "global", "", Matcher{Kind: "domain_suffix", Value: value}, "us"),
		}})
		if err == nil {
			t.Errorf("suffix %q covers a whole top-level domain and must not compile", value)
		}
	}
	for _, value := range []string{"*.example.com", "example.com", "*.corp.example.com", "*.example.co.uk"} {
		if _, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
			scoped("suffix", "global", "", Matcher{Kind: "domain_suffix", Value: value}, "us"),
		}}); err != nil {
			t.Errorf("suffix %q must compile: %v", value, err)
		}
	}
}

// Anything the engine cannot evaluate with certainty must fail at compile time.
func TestCompileRejectsMalformedPolicies(t *testing.T) {
	deny := func(m Matcher) Rule {
		return Rule{ID: "r", Effect: "deny", Scope: Scope{Kind: "global"}, Match: m}
	}
	cases := map[string]Policy{
		"unsupported version":                 {Version: 2, Default: Action{Kind: "deny"}, Rules: []Rule{deny(Matcher{Kind: "any"})}},
		"policy default with an unknown kind": {Version: 1, Default: Action{Kind: "proxy"}, Rules: []Rule{deny(Matcher{Kind: "any"})}},
		"policy default left empty":           {Version: 1, Rules: []Rule{deny(Matcher{Kind: "any"})}},
		"effect other than allow or deny":     {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{{ID: "r", Effect: "maybe", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "any"}}}},
		"empty rule ID":                       {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{{Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "any"}}}},
		"duplicate rule ID":                   {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{deny(Matcher{Kind: "any"}), deny(Matcher{Kind: "cidr", Value: "10.0.0.0/8"})}},
		"global scope with an ID":             {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{{ID: "r", Effect: "deny", Scope: Scope{Kind: "global", ID: "x"}, Match: Matcher{Kind: "any"}}}},
		"region scope without an ID":          {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{{ID: "r", Effect: "deny", Scope: Scope{Kind: "region"}, Match: Matcher{Kind: "any"}}}},
		"unknown scope kind":                  {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{{ID: "r", Effect: "deny", Scope: Scope{Kind: "planet", ID: "earth"}, Match: Matcher{Kind: "any"}}}},
		"unsupported matcher":                 {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{deny(Matcher{Kind: "regex", Value: ".*"})}},
		"any matcher with a value":            {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{deny(Matcher{Kind: "any", Value: "example.com"})}},
		"invalid CIDR":                        {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{deny(Matcher{Kind: "cidr", Value: "10.0.0.0/33"})}},
		"malformed rule domain":               {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{deny(Matcher{Kind: "domain_exact", Value: "bad_domain.example"})}},
		"rule domain that is not ASCII":       {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{deny(Matcher{Kind: "domain_exact", Value: "例子.example"})}},
		"rule domain with a port":             {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{deny(Matcher{Kind: "domain_exact", Value: "example.com:443"})}},
		"rule protocol other than tcp or udp": {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{deny(Matcher{Kind: "any", Protocol: "icmp"})}},
		"allow effect with a deny action":     {Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{{ID: "r", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "any"}, Action: Action{Kind: "deny"}}}},
		"egress rule without compliance_ref": {Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
			{ID: "r", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "any"}, Action: Action{Kind: "egress", Gateway: "us"}}}},
		"empty approved gateway": {Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{" "}, Rules: []Rule{deny(Matcher{Kind: "any"})}},
	}
	for name, p := range cases {
		if _, err := Compile(p); err == nil {
			t.Errorf("%s: must not compile", name)
		}
	}
	if _, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{deny(Matcher{Kind: "any"})}}); err != nil {
		t.Fatalf("the well-formed policy behind the cases must compile: %v", err)
	}
}
