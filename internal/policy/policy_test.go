package policy

import "testing"

func TestDeviceScopeBeatsRegionSpecificity(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{
		{ID: "region-exact", Effect: "allow", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "domain_exact", Value: "api.example.com"}, Action: Action{Kind: "egress", Gateway: "us"}},
		{ID: "device-wildcard", Effect: "allow", Scope: Scope{Kind: "device", ID: "hk-07"}, Match: Matcher{Kind: "domain_suffix", Value: "*.example.com"}, Action: Action{Kind: "egress", Gateway: "jp"}},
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
		{ID: "device-allow", Effect: "allow", Scope: Scope{Kind: "device", ID: "node-a"}, Match: Matcher{Kind: "any"}, Action: Action{Kind: "egress", Gateway: "us"}},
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
		{ID: "a", Effect: "allow", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "domain_suffix", Value: "*.example.com"}, Action: Action{Kind: "egress", Gateway: "us"}},
		{ID: "b", Effect: "allow", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "domain_suffix", Value: "*.example.com"}, Action: Action{Kind: "egress", Gateway: "jp"}},
	}}
	c, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Evaluate(Context{Region: "HK"}, Destination{Domain: "api.example.com"}); err == nil {
		t.Fatal("expected conflict")
	}
}
func TestWildcardDoesNotMatchApex(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
		{ID: "suffix", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "domain_suffix", Value: "*.example.com"}, Action: Action{Kind: "egress", Gateway: "us"}},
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
		{ID: "broad", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "10.0.0.0/8"}, Action: Action{Kind: "egress", Gateway: "us"}},
		{ID: "specific", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "10.1.0.0/16"}, Action: Action{Kind: "egress", Gateway: "jp"}},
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
		{ID: "exact", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "domain_exact", Value: "API.Example.COM."}, Action: Action{Kind: "egress", Gateway: "us"}},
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
