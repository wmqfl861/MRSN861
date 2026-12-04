package policy

import (
	"sync"
	"testing"
)

// Regression tests for the independent code review (CR-01, CR-02, CR-03): the two-layer
// evaluation of ROUTING-AND-EGRESS.md §4 and the one-time validation of the destination.

// A Compiled is shared by every evaluation; it must not carry per-evaluation state.
func TestEvaluateIsSafeForConcurrentUse(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us", "sg", "jp"}, Rules: []Rule{
		hkSuffixUS, hkDefaultJP, hk07DefaultSG,
		{ID: "deny-ssh", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "domain_suffix", Value: "*.ssh.example.com"}},
	}})
	ctx := Context{DeviceID: "hk-07", Region: "HK"}
	want := map[string]Action{"api.example.com": egress("us"), "other.test": egress("sg"), "x.ssh.example.com": {Kind: "deny"}}
	var wg sync.WaitGroup
	for domain, expected := range want {
		wg.Add(1)
		go func(domain string, expected Action) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				got, err := c.Evaluate(ctx, Destination{Domain: domain})
				if err != nil || got.Action != expected {
					t.Errorf("%s: want %+v, got %+v (err=%v)", domain, expected, got.Action, err)
					return
				}
			}
		}(domain, expected)
	}
	wg.Wait()
}

func mustCompile(t *testing.T, p Policy) *Compiled {
	t.Helper()
	c, err := Compile(p)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return c
}

// egress is an egress action as the engine returns it: the defaults are filled in at compile time.
func egress(gateway string) Action {
	return Action{Kind: "egress", Gateway: gateway, FailureMode: "FAIL_CLOSED", IPv6Mode: "BLOCK"}
}

// allow builds an egress rule that carries the compliance reference every egress rule needs.
func allow(id, scopeKind, scopeID, matchKind, value, gateway string) Rule {
	return Rule{ID: id, Effect: "allow", ComplianceRef: "approval/test", Scope: Scope{Kind: scopeKind, ID: scopeID}, Match: Matcher{Kind: matchKind, Value: value}, Action: egress(gateway)}
}

var (
	hkSuffixUS    = allow("hk-suffix-us", "region", "HK", "domain_suffix", "*.example.com", "us")
	hkExactUS     = allow("hk-exact-us", "region", "HK", "domain_exact", "api.example.com", "us")
	hkDefaultJP   = allow("hk-default-jp", "region", "HK", "any", "", "jp")
	hk07SuffixJP  = allow("hk07-suffix-jp", "device", "hk-07", "domain_suffix", "*.example.com", "jp")
	hk07DefaultSG = allow("hk07-default-sg", "device", "hk-07", "any", "", "sg")
)

func TestEvaluateBlueprintVectors(t *testing.T) {
	hk07 := Context{DeviceID: "hk-07", Region: "HK"}
	cases := []struct {
		name        string
		rules       []Rule
		destination string
		want        Action
	}{
		{"vector 1: a region destination rule beats the device default",
			[]Rule{hkSuffixUS, hk07DefaultSG}, "api.example.com", egress("us")},
		{"vector 1: unmatched traffic takes the device default",
			[]Rule{hkSuffixUS, hk07DefaultSG}, "other.test", egress("sg")},
		{"vector 2: the same suffix on the device beats the region",
			[]Rule{hkSuffixUS, hk07DefaultSG, hk07SuffixJP}, "api.example.com", egress("jp")},
		{"vector 3: a device suffix beats a region exact match",
			[]Rule{hkExactUS, hk07SuffixJP}, "api.example.com", egress("jp")},
		{"scoped default: the narrowest scope wins",
			[]Rule{allow("global-default-us", "global", "", "any", "", "us"), hkDefaultJP, hk07DefaultSG}, "anything.test", egress("sg")},
		{"scoped default: a destination rule of a wider scope beats the default of the narrowest one",
			[]Rule{hkSuffixUS, hk07DefaultSG}, "api.example.com", egress("us")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us", "sg", "jp"}, Rules: tc.rules})
			got, err := c.Evaluate(hk07, Destination{Domain: tc.destination})
			if err != nil {
				t.Fatal(err)
			}
			if got.Action != tc.want {
				t.Fatalf("want %+v, got %+v via %v (%s)", tc.want, got.Action, got.RuleIDs, got.Reason)
			}
		})
	}
}

func TestCompileBlueprintVector4RejectsSameScopeConflict(t *testing.T) {
	_, err := Compile(Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{
		hkSuffixUS,
		allow("hk-suffix-jp", "region", "hk", "domain_suffix", "*.example.com", "jp"), // region codes compare case-insensitively
	}})
	if err == nil {
		t.Fatal("two equal-precedence rules with different actions must fail validation")
	}
}

// An any rule with a protocol or port predicate constrains the destination, so it is a
// destination rule of the lowest specificity; only a bare any rule is the default of its scope.
func TestEvaluateAnyWithPredicateIsADestinationRule(t *testing.T) {
	hk07 := Context{DeviceID: "hk-07", Region: "HK"}
	hk443JP := Rule{ID: "hk-https-jp", Effect: "allow", ComplianceRef: "approval/test", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "any", Protocol: "tcp", Port: 443}, Action: egress("jp")}
	hk07443JP := Rule{ID: "hk07-https-jp", Effect: "allow", ComplianceRef: "approval/test", Scope: Scope{Kind: "device", ID: "hk-07"}, Match: Matcher{Kind: "any", Protocol: "tcp", Port: 443}, Action: egress("jp")}
	hkDefaultSG := allow("hk-default-sg", "region", "HK", "any", "", "sg")
	denySSH := Rule{ID: "deny-ssh", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "any", Protocol: "tcp", Port: 22}}
	https := Destination{Domain: "example.com", Protocol: "tcp", Port: 443}
	apiHTTPS := Destination{Domain: "api.example.com", Protocol: "tcp", Port: 443}
	cases := []struct {
		name        string
		rules       []Rule
		destination Destination
		want        Action
	}{
		{"a predicated any of the region beats the device default",
			[]Rule{hk443JP, hk07DefaultSG}, https, egress("jp")},
		{"a predicated any of the device beats a destination rule of the region",
			[]Rule{hkSuffixUS, hk07443JP}, apiHTTPS, egress("jp")},
		{"the bare any of the same scope stays the default for other traffic",
			[]Rule{hkDefaultSG, hk443JP}, Destination{Domain: "example.com", Protocol: "tcp", Port: 80}, egress("sg")},
		{"tcp/443 takes the predicated any rather than the bare any of the same scope",
			[]Rule{hkDefaultSG, hk443JP}, https, egress("jp")},
		{"a domain matcher is more specific than a predicated any in the same scope",
			[]Rule{hkSuffixUS, hk443JP}, apiHTTPS, egress("us")},
		{"a deny with a predicate on any is a veto",
			[]Rule{hk07DefaultSG, denySSH}, Destination{Domain: "example.com", Protocol: "tcp", Port: 22}, Action{Kind: "deny"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us", "sg", "jp"}, Rules: tc.rules})
			got, err := c.Evaluate(hk07, tc.destination)
			if err != nil {
				t.Fatal(err)
			}
			if got.Action != tc.want {
				t.Fatalf("want %+v, got %+v via %v (%s)", tc.want, got.Action, got.RuleIDs, got.Reason)
			}
		})
	}
}

func TestEvaluateIPv4MappedAddressHitsTheSameRulesAsIPv4(t *testing.T) {
	// The default is direct, so a deny rule that fails to match shows up as a wrong route.
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "deny-rfc1918", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "10.0.0.0/8"}},
		{ID: "deny-linklocal", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "fe80::/10"}},
	}})
	for _, ip := range []string{"10.1.2.3", "::ffff:10.1.2.3", "fe80::1"} {
		got, err := c.Evaluate(Context{}, Destination{IP: ip})
		if err != nil || got.Action.Kind != "deny" {
			t.Errorf("%s: want deny, got %+v (err=%v)", ip, got, err)
		}
	}
}

func TestEvaluateRequiresIPFieldForLiterals(t *testing.T) {
	// Use documentation ranges and a deny default. Assert the matching rule, not just denial.
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{
		{ID: "deny-v4", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "192.0.2.0/24"}},
		{ID: "deny-v6", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "2001:db8::/32"}},
	}})
	for _, tc := range []struct{ literal, rule string }{
		{"192.0.2.7", "deny-v4"},
		{"::ffff:192.0.2.7", "deny-v4"},
		{"2001:db8::7", "deny-v6"},
	} {
		t.Run(tc.literal, func(t *testing.T) {
			got, err := c.Evaluate(Context{}, Destination{IP: tc.literal})
			if err != nil || got.Action.Kind != "deny" || len(got.RuleIDs) != 1 || got.RuleIDs[0] != tc.rule {
				t.Errorf("IP: want deny from %q, got %+v (err=%v)", tc.rule, got, err)
			}
			if got, err := c.Evaluate(Context{}, Destination{Domain: tc.literal}); err == nil || got.Action.Kind != "" {
				t.Errorf("Domain: want input error and no decision, got %+v (err=%v)", got, err)
			}
		})
	}
	got, err := c.Evaluate(Context{}, Destination{Domain: "fixture.test", IP: "192.0.2.7"})
	if err != nil || got.Action.Kind != "deny" || len(got.RuleIDs) != 1 || got.RuleIDs[0] != "deny-v4" {
		t.Errorf("DNS name with IP: want deny from deny-v4, got %+v (err=%v)", got, err)
	}
}

func TestEvaluateRejectsInvalidDestinationLiterals(t *testing.T) {
	// Input validation must fail without producing a decision, even when there are no rules.
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "deny"}})
	for _, tc := range []struct {
		name string
		dest Destination
	}{
		{"two different IPv4 addresses", Destination{Domain: "192.0.2.7.", IP: "192.0.2.8"}},
		{"two different IPv6 addresses", Destination{Domain: "2001:db8::7", IP: "2001:db8::8"}},
		{"different address families", Destination{Domain: "192.0.2.7", IP: "2001:db8::7"}},
		{"zoned address in Domain", Destination{Domain: "2001:db8::7%fixture", IP: "2001:db8::7"}},
		{"same address in both fields", Destination{Domain: "192.0.2.7", IP: "::ffff:192.0.2.7"}},
		{"IPv4 with a DNS trailing dot", Destination{Domain: " 192.0.2.7. "}},
		{"noncanonical dotted quad in Domain", Destination{Domain: "192.0.2.007"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := c.Evaluate(Context{}, tc.dest)
			if err == nil || got.Action.Kind != "" {
				t.Errorf("want input error and no decision, got %+v (err=%v)", got, err)
			}
		})
	}
}

// The mirror image of CR-02: a rule written with an IPv4-mapped prefix must select the same
// destinations as its IPv4 spelling, otherwise it would be a deny rule that never matches.
func TestCompileUnmapsIPv4MappedCIDRRules(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "deny-mapped-rfc1918", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "::ffff:10.0.0.0/104"}},
	}})
	for _, ip := range []string{"10.1.2.3", "::ffff:10.1.2.3"} {
		if got, err := c.Evaluate(Context{}, Destination{IP: ip}); err != nil || got.Action.Kind != "deny" {
			t.Errorf("%s: want deny, got %+v (err=%v)", ip, got, err)
		}
	}
	if got, err := c.Evaluate(Context{}, Destination{IP: "198.51.100.7"}); err != nil || got.Action.Kind != "direct" {
		t.Errorf("198.51.100.7: want the policy default, got %+v (err=%v)", got, err)
	}
}

// The review's repro expected deny for a zoned address; the chosen fix is to reject it,
// because a zone never identifies a routable destination.
func TestEvaluateRejectsZonedAddress(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "deny-linklocal", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "fe80::/10"}},
	}})
	for _, ip := range []string{"fe80::1%eth0", "10.1.2.3%eth0"} {
		if got, err := c.Evaluate(Context{}, Destination{IP: ip}); err == nil {
			t.Errorf("%s: want an error, got %+v", ip, got)
		}
	}
}

func TestEvaluateRejectsInvalidDestinationsInEveryScope(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
		{ID: "deny-net", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "10.0.0.0/8"}},
		{ID: "hk-only", Effect: "deny", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "domain_exact", Value: "blocked.example"}},
		allow("all-via-us", "global", "", "any", "", "us"),
	}})
	cases := map[string]Destination{
		"neither domain nor IP": {},
		"malformed domain":      {Domain: "bad_domain..example"},
		"unknown protocol":      {IP: "198.51.100.7", Protocol: "icmp", Port: 1},
		"unparseable IP":        {IP: "198.51.100.256"},
	}
	for name, d := range cases {
		for _, region := range []string{"US", "HK"} {
			if got, err := c.Evaluate(Context{Region: region}, d); err == nil {
				t.Errorf("%s (region %s): want an error, got %+v", name, region, got)
			}
		}
	}
	if got, err := c.Evaluate(Context{}, Destination{Protocol: "TCP", IP: "198.51.100.7"}); err != nil || got.Action.Kind != "egress" {
		t.Errorf("protocol is case-insensitive: got %+v (err=%v)", got, err)
	}
}

// The review's repro expected deny when the caller omits protocol or port; the chosen fix
// is an error, so that a deny with predicates can never be skipped silently.
func TestEvaluateL4PredicatesRequireProtocolAndPort(t *testing.T) {
	l4 := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "deny-ssh-out", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "0.0.0.0/0", Protocol: "tcp", Port: 22}},
	}})
	ip := "198.51.100.7"
	for name, d := range map[string]Destination{
		"protocol without port": {IP: ip, Protocol: "tcp"},
		"port without protocol": {IP: ip, Port: 22},
		"neither":               {IP: ip},
	} {
		if got, err := l4.Evaluate(Context{}, d); err == nil {
			t.Errorf("%s: want an error because the policy has protocol/port predicates, got %+v", name, got)
		}
	}
	if got, err := l4.Evaluate(Context{}, Destination{IP: ip, Protocol: "TCP", Port: 22}); err != nil || got.Action.Kind != "deny" {
		t.Errorf("tcp/22: want deny, got %+v (err=%v)", got, err)
	}
	if got, err := l4.Evaluate(Context{}, Destination{IP: ip, Protocol: "tcp", Port: 443}); err != nil || got.Action.Kind != "direct" {
		t.Errorf("tcp/443: want the policy default, got %+v (err=%v)", got, err)
	}

	noL4 := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "deny-net", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "cidr", Value: "10.0.0.0/8"}},
	}})
	if got, err := noL4.Evaluate(Context{}, Destination{IP: ip}); err != nil || got.Action.Kind != "direct" {
		t.Errorf("without protocol/port predicates the fields stay optional: got %+v (err=%v)", got, err)
	}
}
