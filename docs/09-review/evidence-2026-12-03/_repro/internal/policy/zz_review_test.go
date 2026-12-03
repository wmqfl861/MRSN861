package policy

import "testing"

func mustCompile(t *testing.T, p Policy) *Compiled {
	t.Helper()
	c, err := Compile(p)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return c
}

// ROUTING-AND-EGRESS.md §4, test vector 1:
// "HK region suffix rule routes example.com subdomains to US; device hk-07 default is SG:
//
//	matching subdomain uses US, unmatched traffic SG."
//
// The only way to express a device default in schema v1 is a device-scope "any" rule.
func TestReview_Vector1_RegionDestinationRuleVsDeviceDefault(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us", "sg"}, Rules: []Rule{
		{ID: "hk-suffix-us", Effect: "allow", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "domain_suffix", Value: "*.example.com"}, Action: Action{Kind: "egress", Gateway: "us"}},
		{ID: "hk07-default-sg", Effect: "allow", Scope: Scope{Kind: "device", ID: "hk-07"}, Match: Matcher{Kind: "any"}, Action: Action{Kind: "egress", Gateway: "sg"}},
	}})
	ctx := Context{DeviceID: "hk-07", Region: "HK"}
	got, err := c.Evaluate(ctx, Destination{Domain: "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("api.example.com -> %+v", got)
	if got.Action.Gateway != "us" {
		t.Errorf("blueprint vector 1 expects US for the matching subdomain, got gateway %q via %v", got.Action.Gateway, got.RuleIDs)
	}
	other, err := c.Evaluate(ctx, Destination{Domain: "other.test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("other.test -> %+v", other)
	if other.Action.Gateway != "sg" {
		t.Errorf("unmatched traffic should use the device default SG, got %+v", other)
	}
}

// A scoped default that is an egress cannot be written as the policy default at all.
func TestReview_ScopedEgressDefaultIsNotExpressible(t *testing.T) {
	_, err := Compile(Policy{Version: 1, Default: Action{Kind: "egress", Gateway: "sg"}, ApprovedGateways: []string{"sg"}})
	t.Logf("default egress compile error: %v", err)
}

func TestReview_IPv4MappedIPv6BypassesCIDRDeny(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "deny-rfc1918", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "10.0.0.0/8"}},
	}})
	plain, _ := c.Evaluate(Context{}, Destination{IP: "10.1.2.3"})
	mapped, err := c.Evaluate(Context{}, Destination{IP: "::ffff:10.1.2.3"})
	t.Logf("10.1.2.3 -> %s ; ::ffff:10.1.2.3 -> %s (err=%v)", plain.Action.Kind, mapped.Action.Kind, err)
	if mapped.Action.Kind != "deny" {
		t.Errorf("IPv4-mapped IPv6 form of a denied address was not denied: %+v", mapped)
	}
}

func TestReview_ZonedIPv6BypassesCIDRDeny(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "deny-linklocal", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "fe80::/10"}},
	}})
	plain, _ := c.Evaluate(Context{}, Destination{IP: "fe80::1"})
	zoned, err := c.Evaluate(Context{}, Destination{IP: "fe80::1%eth0"})
	t.Logf("fe80::1 -> %s ; fe80::1%%eth0 -> %s (err=%v)", plain.Action.Kind, zoned.Action.Kind, err)
	if zoned.Action.Kind != "deny" {
		t.Errorf("zoned form of a denied address was not denied: %+v", zoned)
	}
}

func TestReview_DenyWithProtocolPredicateSkippedWhenCallerOmitsProtocol(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "deny-ssh-out", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "0.0.0.0/0", Protocol: "tcp", Port: 22}},
	}})
	full, _ := c.Evaluate(Context{}, Destination{IP: "198.51.100.7", Protocol: "tcp", Port: 22})
	noProto, _ := c.Evaluate(Context{}, Destination{IP: "198.51.100.7", Port: 22})
	noPort, _ := c.Evaluate(Context{}, Destination{IP: "198.51.100.7", Protocol: "tcp"})
	t.Logf("tcp/22 -> %s ; port only -> %s ; proto only -> %s", full.Action.Kind, noProto.Action.Kind, noPort.Action.Kind)
	if noProto.Action.Kind != "deny" || noPort.Action.Kind != "deny" {
		t.Errorf("deny with predicates is skipped when the caller leaves protocol or port empty")
	}
}

func TestReview_CompileAcceptsStaticallyConflictingRules(t *testing.T) {
	_, err := Compile(Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{
		{ID: "a", Effect: "allow", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "domain_suffix", Value: "*.example.com"}, Action: Action{Kind: "egress", Gateway: "us"}},
		{ID: "b", Effect: "allow", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "domain_suffix", Value: "*.example.com"}, Action: Action{Kind: "egress", Gateway: "jp"}},
	}})
	t.Logf("compile error for same scope + same matcher + different gateway: %v", err)
	if err == nil {
		t.Errorf("validation accepted two rules that can never be evaluated without a conflict")
	}
}

func TestReview_EmptyDestinationGetsARoute(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
		{ID: "all-via-us", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "any"}, Action: Action{Kind: "egress", Gateway: "us"}},
	}})
	got, err := c.Evaluate(Context{}, Destination{})
	t.Logf("empty destination -> %+v err=%v", got, err)
	if err == nil {
		t.Errorf("a destination with neither domain nor IP was routed instead of rejected")
	}
}

func TestReview_MalformedDomainOnlyRejectedIfADomainRuleIsInScope(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "deny-net", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "10.0.0.0/8"}},
		{ID: "hk-only", Effect: "deny", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "domain_exact", Value: "blocked.example"}},
	}})
	us, errUS := c.Evaluate(Context{Region: "US"}, Destination{Domain: "bad_domain..example"})
	_, errHK := c.Evaluate(Context{Region: "HK"}, Destination{Domain: "bad_domain..example"})
	t.Logf("same malformed domain: region US -> %s err=%v ; region HK -> err=%v", us.Action.Kind, errUS, errHK)
	if (errUS == nil) != (errHK == nil) {
		t.Errorf("malformed destination handling depends on which rules happen to be in scope")
	}
}

func TestReview_UnknownScopeIDIsSilentlyInert(t *testing.T) {
	_, err := Compile(Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "typo", Effect: "deny", Scope: Scope{Kind: "region", ID: "HONGKONG-TYPO"}, Match: Matcher{Kind: "any"}},
	}})
	t.Logf("compile error for a region ID that exists nowhere: %v", err)
	if err == nil {
		t.Errorf("a deny rule scoped to a non-existent region compiles and can never match")
	}
}

func TestReview_TLDWideSuffixAccepted(t *testing.T) {
	_, err := Compile(Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
		{ID: "all-com", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "domain_suffix", Value: "*.com"}, Action: Action{Kind: "egress", Gateway: "us"}},
	}})
	t.Logf("compile error for *.com: %v", err)
}
