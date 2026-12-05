package policy

import "testing"

func TestDeviceScopeBeatsRegionSpecificity(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{
		scoped("region-exact", "region", "HK", Matcher{Kind: "domain_exact", Value: "api.example.com"}, "us"),
		scoped("device-wildcard", "device", "hk-07", Matcher{Kind: "domain_suffix", Value: "*.example.com"}, "jp"),
	}}
	c, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Evaluate(Context{DeviceID: "hk-07", Region: "HK"}, Destination{Domain: "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Action.Gateway != "jp" {
		t.Fatalf("expected device rule jp, got %+v", got)
	}
}
func TestGlobalDenyOverridesDeviceAllow(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
		scoped("device-allow", "device", "node-a", Matcher{Kind: "any"}, "us"),
		{ID: "global-deny", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "domain_suffix", Value: "*.blocked.test"}},
	}}
	c, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Evaluate(Context{DeviceID: "node-a"}, Destination{Domain: "x.blocked.test"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Action.Kind != "deny" {
		t.Fatalf("expected deny, got %+v", got)
	}
}
func TestEqualPrecedenceConflict(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{
		scoped("a", "region", "HK", Matcher{Kind: "domain_suffix", Value: "*.example.com"}, "us"),
		scoped("b", "region", "HK", Matcher{Kind: "domain_suffix", Value: "*.example.com"}, "jp"),
	}}
	// ROUTING-AND-EGRESS.md §4 step 4: a conflict is a validation failure, not an evaluation surprise.
	if _, err := Compile(p); err == nil {
		t.Fatal("expected same-scope conflict to be rejected at compile time")
	}
}
func TestWildcardDoesNotMatchApex(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
		scoped("suffix", "global", "", Matcher{Kind: "domain_suffix", Value: "*.example.com"}, "us"),
	}}
	c, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Evaluate(Context{}, Destination{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Action.Kind != "direct" {
		t.Fatalf("apex must not match wildcard: %+v", got)
	}
}
func TestCIDRLongestPrefixWins(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{
		scoped("broad", "global", "", Matcher{Kind: "cidr", Value: "10.0.0.0/8"}, "us"),
		scoped("specific", "global", "", Matcher{Kind: "cidr", Value: "10.1.0.0/16"}, "jp"),
	}}
	c, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Evaluate(Context{}, Destination{IP: "10.1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Action.Gateway != "jp" {
		t.Fatalf("expected longest prefix, got %+v", got)
	}
}
func TestDomainNormalization(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
		scoped("exact", "global", "", Matcher{Kind: "domain_exact", Value: "API.Example.COM."}, "us"),
	}}
	c, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Evaluate(Context{}, Destination{Domain: "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Action.Gateway != "us" {
		t.Fatalf("expected normalized exact match, got %+v", got)
	}
}
func TestDefaultEgressRejected(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "egress", Gateway: "us"}, ApprovedGateways: []string{"us"}}
	if _, err := Compile(p); err == nil {
		t.Fatal("expected default egress to be rejected")
	}
}

func TestMalformedDomainFailsClosed(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{{ID: "domain", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "domain_exact", Value: "example.com"}, Action: Action{Kind: "direct"}}}}
	c, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Evaluate(Context{}, Destination{Domain: "bad_domain.example.com"}); err == nil {
		t.Fatal("expected malformed destination domain to fail closed")
	}
}

func TestDenyRuleCannotCarryGateway(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{{ID: "deny", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "any"}, Action: Action{Kind: "deny", Gateway: "unexpected"}}}}
	if _, err := Compile(p); err == nil {
		t.Fatal("expected deny rule with gateway to be rejected")
	}
}
