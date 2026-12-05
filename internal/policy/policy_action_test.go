package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

// Regression tests for CR-09 (what an egress action must carry) and CR-18 (compliance reference).

func TestEvaluateReturnsEgressActionWithDefaultsFilled(t *testing.T) {
	c := mustCompile(t, Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"hk-egress-01", "hk-egress-02"}, Rules: []Rule{
		{ID: "own-service", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "domain_suffix", Value: "*.example.com"},
			Action: Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: "hk-egress-02", FailureMode: "FAIL_OPEN", IPv6Mode: "TUNNEL"}, ComplianceRef: "approval/1"},
		{ID: "api", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "domain_exact", Value: "api.example.com"},
			Action: Action{Kind: "egress", Gateway: "hk-egress-01"}, ComplianceRef: "approval/2"},
	}})
	bare, err := c.Evaluate(Context{}, Destination{Domain: "api.example.com"})
	if err != nil || bare.Action != (Action{Kind: "egress", Gateway: "hk-egress-01", FailureMode: "FAIL_CLOSED", IPv6Mode: "BLOCK"}) {
		t.Fatalf("omitted modes must be filled with FAIL_CLOSED and BLOCK: %+v (err=%v)", bare, err)
	}
	explicit, err := c.Evaluate(Context{}, Destination{Domain: "www.example.com"})
	want := Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: "hk-egress-02", FailureMode: "FAIL_OPEN", IPv6Mode: "TUNNEL"}
	if err != nil || explicit.Action != want {
		t.Fatalf("explicit fields must be returned as written: want %+v, got %+v (err=%v)", want, explicit.Action, err)
	}
}

func TestCompileRejectsInvalidAction(t *testing.T) {
	egressRule := func(a Action) []Rule {
		return []Rule{{ID: "r", Effect: "allow", Scope: Scope{Kind: "global"}, Match: exampleSuffix, Action: a, ComplianceRef: "approval/1"}}
	}
	direct := Action{Kind: "direct"}
	cases := []struct {
		name    string
		def     Action
		rules   []Rule
		wantErr string
	}{
		{"unknown failure mode", direct, egressRule(Action{Kind: "egress", Gateway: "us", FailureMode: "fail_open"}),
			`failure mode "fail_open" must be FAIL_CLOSED or FAIL_OPEN`},
		{"unknown IPv6 mode", direct, egressRule(Action{Kind: "egress", Gateway: "us", IPv6Mode: "ALLOW"}),
			`IPv6 mode "ALLOW" must be BLOCK, TUNNEL or DIRECT`},
		{"backup equals the primary gateway", direct, egressRule(Action{Kind: "egress", Gateway: "us", BackupGateway: "us"}),
			`backup gateway must differ from the primary gateway "us"`},
		{"backup is not approved", direct, egressRule(Action{Kind: "egress", Gateway: "us", BackupGateway: "jp"}),
			`backup gateway "jp" is not approved`},
		{"gateway on a direct action", direct, egressRule(Action{Kind: "direct", Gateway: "us"}),
			"direct action takes no gateway, backup_gateway, failure_mode or ipv6_mode"},
		{"backup gateway on a direct action", direct, egressRule(Action{Kind: "direct", BackupGateway: "us"}),
			"direct action takes no gateway, backup_gateway, failure_mode or ipv6_mode"},
		{"failure mode on a direct action", direct, egressRule(Action{Kind: "direct", FailureMode: "FAIL_OPEN"}),
			"direct action takes no gateway, backup_gateway, failure_mode or ipv6_mode"},
		{"IPv6 mode on a direct action", direct, egressRule(Action{Kind: "direct", IPv6Mode: "DIRECT"}),
			"direct action takes no gateway, backup_gateway, failure_mode or ipv6_mode"},
		{"failure mode on a deny rule", direct, []Rule{{ID: "r", Effect: "deny", Scope: Scope{Kind: "global"}, Match: exampleSuffix, Action: Action{Kind: "deny", IPv6Mode: "TUNNEL"}}},
			"deny effect cannot have routing action"},
		{"IPv6 mode on the policy default", Action{Kind: "direct", IPv6Mode: "DIRECT"}, nil,
			"default action: direct action takes no gateway, backup_gateway, failure_mode or ipv6_mode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile(Policy{Version: 1, Default: tc.def, ApprovedGateways: []string{"us"}, Rules: tc.rules})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestCompileAcceptsExplicitEgressModes(t *testing.T) {
	for _, a := range []Action{
		{Kind: "egress", Gateway: "us"},
		{Kind: "egress", Gateway: "us", BackupGateway: "jp"},
		{Kind: "egress", Gateway: "us", FailureMode: "FAIL_CLOSED"},
		{Kind: "egress", Gateway: "us", FailureMode: "FAIL_OPEN"},
		{Kind: "egress", Gateway: "us", IPv6Mode: "BLOCK"},
		{Kind: "egress", Gateway: "us", IPv6Mode: "TUNNEL"},
		{Kind: "egress", Gateway: "us", IPv6Mode: "DIRECT"},
	} {
		if _, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{
			{ID: "r", Effect: "allow", Scope: Scope{Kind: "global"}, Match: exampleSuffix, Action: a, ComplianceRef: "approval/1"},
		}}); err != nil {
			t.Errorf("%+v must compile: %v", a, err)
		}
	}
}

// The conflict check compares actions as the engine will apply them, defaults included.
func TestCompileConflictCompareActionsAfterDefaultsAreFilled(t *testing.T) {
	base := scoped("a", "region", "HK", exampleSuffix, "us")
	same := scoped("b", "region", "HK", exampleSuffix, "us")
	same.Action.FailureMode = "FAIL_CLOSED"
	if _, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{base, same}}); err != nil {
		t.Fatalf("an omitted mode is the default, so the actions are the same: %v", err)
	}
	for _, different := range []Action{
		{Kind: "egress", Gateway: "us", FailureMode: "FAIL_OPEN"},
		{Kind: "egress", Gateway: "us", IPv6Mode: "TUNNEL"},
		{Kind: "egress", Gateway: "us", BackupGateway: "jp"},
	} {
		other := scoped("b", "region", "HK", exampleSuffix, "us")
		other.Action = different
		_, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"us", "jp"}, Rules: []Rule{base, other}})
		if err == nil || !strings.Contains(err.Error(), "policy conflict") {
			t.Errorf("%+v routes differently from %+v: want a policy conflict, got %v", different, base.Action, err)
		}
	}
}

func TestCompileRequiresComplianceRefOnEgressRules(t *testing.T) {
	for name, ref := range map[string]string{"missing": "", "blank": " \t"} {
		_, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"us"}, Rules: []Rule{
			{ID: "own-service", Effect: "allow", Scope: Scope{Kind: "global"}, Match: exampleSuffix, Action: egress("us"), ComplianceRef: ref},
		}})
		if err == nil || !strings.Contains(err.Error(), "own-service") || !strings.Contains(err.Error(), "compliance_ref") {
			t.Errorf("%s compliance_ref: want a compile error that names the rule and the field, got %v", name, err)
		}
	}
	for _, r := range []Rule{
		{ID: "direct", Effect: "allow", Scope: Scope{Kind: "global"}, Match: exampleSuffix, Action: Action{Kind: "direct"}},
		{ID: "deny", Effect: "deny", Scope: Scope{Kind: "global"}, Match: exampleSuffix},
	} {
		if _, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"us"}, Rules: []Rule{r}}); err != nil {
			t.Errorf("rule %s does not enable egress and needs no compliance_ref: %v", r.ID, err)
		}
	}
}

func TestActionAndRuleJSONFieldNames(t *testing.T) {
	var r Rule
	src := `{"id":"r","effect":"allow","scope":{"kind":"global"},"match":{"kind":"any"},` +
		`"action":{"kind":"egress","gateway":"us","backup_gateway":"jp","failure_mode":"FAIL_OPEN","ipv6_mode":"TUNNEL"},"compliance_ref":"approval/1"}`
	if err := json.Unmarshal([]byte(src), &r); err != nil {
		t.Fatal(err)
	}
	want := Rule{ID: "r", Effect: "allow", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "any"},
		Action: Action{Kind: "egress", Gateway: "us", BackupGateway: "jp", FailureMode: "FAIL_OPEN", IPv6Mode: "TUNNEL"}, ComplianceRef: "approval/1"}
	if r != want {
		t.Fatalf("JSON field names of the schema: want %+v, got %+v", want, r)
	}
}
