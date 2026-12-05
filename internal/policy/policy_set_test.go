package policy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Destination sets: a named, approved list of destinations that rules and gateways refer to by
// name, instead of copying the same domains into the policy of every region.

// setInventory is testInventory plus one approved set of two matchers, which hk-egress-01
// forwards to.
func setInventory() *Inventory {
	inv := testInventory()
	inv.DestinationSets = map[string]DestinationSet{
		"corp": {ComplianceRef: "approvals/destinations/corp", Matchers: []Matcher{
			{Kind: "domain_suffix", Value: "*.corp.example"},
			{Kind: "cidr", Value: "203.0.113.0/24"},
		}},
	}
	inv.GatewayDestinationSets["hk-egress-01"] = []string{"corp"}
	return inv
}

func setRule(id string) Rule {
	return Rule{ID: id, Effect: "allow", Scope: Scope{Kind: "device", ID: "hk-server-02"}, Match: Matcher{Kind: "set", Value: "corp"}, Action: Action{Kind: "egress", Gateway: "hk-egress-01"}}
}

// The rule matches a destination when any matcher of the set matches it, and it is that rule
// that the decision names.
func TestSetMatcherMatchesEveryMember(t *testing.T) {
	compiled, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{setRule("via-corp")}}, setInventory())
	if err != nil {
		t.Fatal(err)
	}
	ctx := Context{DeviceID: "hk-server-02"}
	cases := map[string]struct {
		d    Destination
		want string // the rule ID for an egress decision, or "" for the policy default
	}{
		"a subdomain of the suffix":                  {Destination{Domain: "api.corp.example"}, "via-corp"},
		"an address of the CIDR":                     {Destination{IP: "203.0.113.8"}, "via-corp"},
		"an address of the CIDR in IPv4-mapped form": {Destination{IP: "::ffff:203.0.113.8"}, "via-corp"},
		"the apex of the suffix":                     {Destination{Domain: "corp.example"}, ""},
		"a name that only ends with the same text":   {Destination{Domain: "notcorp.example"}, ""},
		"an address outside the CIDR":                {Destination{IP: "198.51.100.1"}, ""},
		"a name and an address of which one matches": {Destination{Domain: "other.example", IP: "203.0.113.9"}, "via-corp"},
	}
	for name, tc := range cases {
		d, err := compiled.Evaluate(ctx, tc.d)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if tc.want == "" {
			if d.Action.Kind != "deny" || len(d.RuleIDs) != 0 {
				t.Errorf("%s: want the policy default, got %+v", name, d)
			}
		} else if d.Action.Kind != "egress" || !reflect.DeepEqual(d.RuleIDs, []string{tc.want}) || d.DestinationSet != "corp" {
			t.Errorf("%s: want egress by %s with the destination set named, got %+v", name, tc.want, d)
		}
	}
	// The rule is still scoped to its device: another device does not reach it. The policy
	// default is deny here too, so what tells the two apart is that no rule is named.
	if d, err := compiled.Evaluate(Context{DeviceID: "cn-server-01"}, Destination{Domain: "api.corp.example"}); err != nil || d.Action.Kind != "deny" || len(d.RuleIDs) != 0 {
		t.Errorf("cn-server-01: want the policy default with no rule named, got %+v, %v", d, err)
	}
}

// A deny rule matches by set like an allow rule, and it is a veto for every member of the set.
func TestSetMatcherDeniesEveryMember(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "direct"}, Rules: []Rule{
		{ID: "corp-deny", Effect: "deny", Scope: Scope{Kind: "global"}, Match: Matcher{Kind: "set", Value: "corp"}},
	}}
	compiled, err := CompileWithInventory(p, setInventory())
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		d    Destination
		want string
	}{
		"a subdomain of the suffix":     {Destination{Domain: "a.corp.example"}, "corp-deny"},
		"an address of the CIDR":        {Destination{IP: "203.0.113.8"}, "corp-deny"},
		"a destination outside the set": {Destination{Domain: "other.example"}, ""},
	} {
		d, err := compiled.Evaluate(Context{}, tc.d)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if tc.want == "" {
			if d.Action.Kind != "direct" || len(d.RuleIDs) != 0 || d.DestinationSet != "" {
				t.Errorf("%s: want the policy default, got %+v", name, d)
			}
		} else if d.Action.Kind != "deny" || !reflect.DeepEqual(d.RuleIDs, []string{tc.want}) || d.DestinationSet != "corp" {
			t.Errorf("%s: want a deny by %s with the destination set named, got %+v", name, tc.want, d)
		}
	}
}

// A decision names the destination set its rule matched by. That is the tag the egress selector
// needs for the gateway, so a caller that holds only the decision does not have to look the set
// up in the policy and the inventory. A rule with explicit matchers names no set.
func TestDecisionNamesTheDestinationSet(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{
		setRule("via-corp"),
		egressRule("explicit", Scope{Kind: "device", ID: "cn-server-01"}, Matcher{Kind: "domain_suffix", Value: "*.other.example"}, Action{Kind: "egress", Gateway: "hk-egress-01"}),
	}}
	compiled, err := CompileWithInventory(p, setInventory())
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		ctx     Context
		d       Destination
		wantSet string
	}{
		"a rule that matches by set":      {Context{DeviceID: "hk-server-02"}, Destination{Domain: "a.corp.example"}, "corp"},
		"a rule with an explicit matcher": {Context{DeviceID: "cn-server-01"}, Destination{Domain: "a.other.example"}, ""},
		"a destination no rule matches":   {Context{DeviceID: "hk-server-02"}, Destination{Domain: "a.elsewhere.example"}, ""},
	} {
		d, err := compiled.Evaluate(tc.ctx, tc.d)
		if err != nil || d.DestinationSet != tc.wantSet {
			t.Errorf("%s: want destination set %q, got %+v, %v", name, tc.wantSet, d, err)
		}
	}
	// The decision is JSON with the set in it, for a caller that reads the command's output.
	b, err := json.Marshal(Decision{Action: Action{Kind: "egress", Gateway: "g"}, RuleIDs: []string{"r"}, Reason: "why", ScopeKind: "device", DestinationSet: "corp"})
	if err != nil || !strings.Contains(string(b), `"destination_set":"corp"`) {
		t.Errorf("the destination set is part of the JSON decision: %s, %v", b, err)
	}
	plain, err := json.Marshal(Decision{Action: Action{Kind: "direct"}, Reason: "policy default"})
	if err != nil || strings.Contains(string(plain), "destination_set") {
		t.Errorf("without a set the field is left out: %s, %v", plain, err)
	}
}

// The protocol and port of a set rule are predicates of every member, as they are of any rule.
func TestSetMatcherAppliesThePredicatesOfTheRule(t *testing.T) {
	r := setRule("via-corp")
	r.Match.Protocol, r.Match.Port = "TCP", 443
	compiled, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{r}}, setInventory())
	if err != nil {
		t.Fatal(err)
	}
	ctx := Context{DeviceID: "hk-server-02"}
	for name, tc := range map[string]struct {
		d    Destination
		want string
	}{
		"tcp 443 on the name":     {Destination{Domain: "api.corp.example", Protocol: "tcp", Port: 443}, "egress"},
		"tcp 443 on the address":  {Destination{IP: "203.0.113.8", Protocol: "tcp", Port: 443}, "egress"},
		"udp 443 on the name":     {Destination{Domain: "api.corp.example", Protocol: "udp", Port: 443}, "deny"},
		"tcp 8443 on the address": {Destination{IP: "203.0.113.8", Protocol: "tcp", Port: 8443}, "deny"},
	} {
		// A policy with a predicate needs both protocol and port from the destination.
		d, err := compiled.Evaluate(ctx, tc.d)
		if err != nil || d.Action.Kind != tc.want {
			t.Errorf("%s: want %s, got %+v, %v", name, tc.want, d, err)
		}
	}
	if _, err := compiled.Evaluate(ctx, Destination{Domain: "api.corp.example"}); err == nil {
		t.Error("a destination without protocol and port must be an error, as for any rule with a predicate")
	}
}

// Within its scope, a set rule has the specificity of the member that matches. It therefore
// competes with explicit matchers exactly as if it were written out.
func TestSetMatcherTakesItsSpecificityFromTheMatchingMember(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{
		{ID: "corp-set", Effect: "allow", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "set", Value: "corp"}, Action: Action{Kind: "egress", Gateway: "hk-egress-01"}},
		{ID: "api-exact", Effect: "allow", ComplianceRef: "approval/1", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "domain_exact", Value: "api.corp.example"}, Action: Action{Kind: "egress", Gateway: "hk-egress-02"}},
		{ID: "first-half", Effect: "allow", ComplianceRef: "approval/1", Scope: Scope{Kind: "region", ID: "HK"}, Match: Matcher{Kind: "cidr", Value: "203.0.113.0/25"}, Action: Action{Kind: "egress", Gateway: "hk-egress-02"}},
	}}
	compiled, err := CompileWithInventory(p, setInventory())
	if err != nil {
		t.Fatal(err)
	}
	// The rules are scoped to the region, so the context of the device has to carry it.
	ctx, err := setInventory().ResolveContext(Context{DeviceID: "hk-server-02"})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		d    Destination
		want []string
	}{
		"an exact name beats the suffix member":         {Destination{Domain: "api.corp.example"}, []string{"api-exact"}},
		"another subdomain is left to the set":          {Destination{Domain: "www.corp.example"}, []string{"corp-set"}},
		"an address in the /25 beats the /24 member":    {Destination{IP: "203.0.113.8"}, []string{"first-half"}},
		"an address outside the /25 is left to the set": {Destination{IP: "203.0.113.200"}, []string{"corp-set"}},
	} {
		d, err := compiled.Evaluate(ctx, tc.d)
		if err != nil || !reflect.DeepEqual(d.RuleIDs, tc.want) {
			t.Errorf("%s: want %v, got %+v, %v", name, tc.want, d, err)
		}
	}
}

// A set rule that overlaps another rule of the same scope with a different action is a conflict,
// like any two rules that select different actions for the same destinations.
func TestSetMatcherConflictsWithOtherRules(t *testing.T) {
	explicit := Rule{ID: "explicit", Effect: "allow", ComplianceRef: "approval/1", Scope: Scope{Kind: "device", ID: "hk-server-02"}, Match: Matcher{Kind: "domain_suffix", Value: "corp.example"}, Action: Action{Kind: "egress", Gateway: "hk-egress-02"}}
	// Two sets conflict through a member they list identically. A member that merely contains
	// another rule's matcher is decided by specificity, as for explicit matchers.
	otherSet := func() *Inventory {
		inv := setInventory()
		inv.DestinationSets["other"] = DestinationSet{ComplianceRef: "approval/2", Matchers: []Matcher{{Kind: "domain_suffix", Value: "corp.example"}}}
		return inv
	}
	overlap := Rule{ID: "overlap", Effect: "allow", Scope: Scope{Kind: "device", ID: "hk-server-02"}, Match: Matcher{Kind: "set", Value: "other"}, Action: Action{Kind: "egress", Gateway: "hk-egress-02"}}
	cases := map[string]struct {
		rules   []Rule
		inv     *Inventory
		wantErr string
	}{
		"a set member and an explicit matcher": {
			[]Rule{setRule("a"), explicit}, setInventory(),
			`policy conflict: rules a and explicit select different actions for the same destinations in device hk-server-02 scope`},
		"members of two sets": {
			[]Rule{setRule("a"), overlap}, otherSet(),
			`policy conflict: rules a and overlap select different actions for the same destinations in device hk-server-02 scope`},
	}
	for name, tc := range cases {
		p := Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: tc.rules}
		if _, err := CompileWithInventory(p, tc.inv); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.wantErr, err)
		}
	}
	// The same actions are not a conflict, and a destination outside the overlap is not either.
	same := explicit
	same.Action = Action{Kind: "egress", Gateway: "hk-egress-01"}
	if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{setRule("a"), same}}, setInventory()); err != nil {
		t.Errorf("equal actions are not a conflict: %v", err)
	}
	away := explicit
	away.Match = Matcher{Kind: "domain_suffix", Value: "elsewhere.example"}
	if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{setRule("a"), away}}, setInventory()); err != nil {
		t.Errorf("rules that cannot select the same destination are not a conflict: %v", err)
	}
}

// A set is defined by the inventory. Without one there is nothing to resolve it against, and a
// rule that silently matched nothing would be worse than an error.
func TestSetMatcherNeedsAnInventoryThatKnowsTheSet(t *testing.T) {
	p := Policy{Version: 1, Default: Action{Kind: "deny"}, ApprovedGateways: []string{"hk-egress-01"}, Rules: []Rule{setRule("a")}}
	if _, err := Compile(p); err == nil || !strings.Contains(err.Error(), `rule a: destination set "corp" cannot be resolved without an inventory`) {
		t.Errorf("permissive compile: want an error for the set, got %v", err)
	}
	if _, err := CompileWithInventory(p, testInventory()); err == nil || !strings.Contains(err.Error(), `rule a: destination set "corp" is not in the inventory`) {
		t.Errorf("strict compile: want an error for the unknown set, got %v", err)
	}
	r := setRule("a")
	r.Match.Value = " "
	p.Rules = []Rule{r}
	if _, err := CompileWithInventory(p, setInventory()); err == nil || !strings.Contains(err.Error(), `rule a: destination set ID is required`) {
		t.Errorf("want an error for a blank set ID, got %v", err)
	}
}

// ROUTING-AND-EGRESS §10 requires the owner's confirmation of a destination before egress is
// enabled to it. A set carries that confirmation, so a rule that matches by set needs no second
// one. The compiler checks that the set really has one.
func TestSetRuleTakesItsComplianceReferenceFromTheSet(t *testing.T) {
	if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{setRule("a")}}, setInventory()); err != nil {
		t.Fatalf("a set rule needs no compliance_ref of its own: %v", err)
	}
	r := setRule("a")
	r.ComplianceRef = "approvals/destinations/corp-rule"
	if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{r}}, setInventory()); err != nil {
		t.Errorf("a compliance_ref on the rule stays allowed: %v", err)
	}
	inv := setInventory()
	inv.DestinationSets["corp"] = DestinationSet{Matchers: []Matcher{{Kind: "domain_suffix", Value: "*.corp.example"}}}
	_, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}, Rules: []Rule{setRule("a")}}, inv)
	if err == nil || !strings.Contains(err.Error(), `destination set "corp" needs compliance_ref`) {
		t.Errorf("a set without the owner's confirmation must make the inventory invalid, got %v", err)
	}
}

func TestNormalizeDestinationSet(t *testing.T) {
	got, err := NormalizeDestinationSet([]Matcher{
		{Kind: "domain_suffix", Value: "Corp.Example."},
		{Kind: "domain_exact", Value: "WWW.Corp.Example"},
		{Kind: "cidr", Value: "203.0.113.7/24"},
		{Kind: "cidr", Value: "::ffff:198.51.100.0/120"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []Matcher{
		{Kind: "domain_suffix", Value: "*.corp.example"},
		{Kind: "domain_exact", Value: "www.corp.example"},
		{Kind: "cidr", Value: "203.0.113.0/24"},
		{Kind: "cidr", Value: "198.51.100.0/24"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("normalized:\n got %+v\nwant %+v", got, want)
	}
	// The input is not changed.
	source := []Matcher{{Kind: "domain_suffix", Value: "corp.example"}}
	if _, err := NormalizeDestinationSet(source); err != nil || source[0].Value != "corp.example" {
		t.Errorf("NormalizeDestinationSet must not change its input: %+v, %v", source, err)
	}

	valid := Matcher{Kind: "domain_suffix", Value: "*.corp.example"}
	rejected := map[string]struct {
		matchers []Matcher
		wantErr  string
	}{
		"no matchers":                 {nil, "a destination set needs at least one matcher"},
		"a protocol on a member":      {[]Matcher{{Kind: "cidr", Value: "203.0.113.0/24", Protocol: "tcp"}}, "destination set matcher 1 takes no protocol or port; put them on the rule"},
		"a port on the second member": {[]Matcher{valid, {Kind: "cidr", Value: "203.0.113.0/24", Port: 443}}, "destination set matcher 2 takes no protocol or port; put them on the rule"},
		"an any member":               {[]Matcher{valid, {Kind: "any"}}, `destination set matcher 2: "any" would make every destination a member`},
		"a nested set":                {[]Matcher{{Kind: "set", Value: "corp"}}, `destination set matcher 1: kind "set" is not allowed inside a set`},
		"an unsupported kind":         {[]Matcher{{Kind: "regex", Value: ".*"}}, `destination set matcher 1: kind "regex" is not supported`},
		"an invalid domain":           {[]Matcher{{Kind: "domain_exact", Value: "bad domain"}}, "destination set matcher 1: invalid domain"},
		"an IP literal as domain":     {[]Matcher{{Kind: "domain_exact", Value: "203.0.113.1"}}, "destination set matcher 1: IP-like value"},
		"an invalid CIDR":             {[]Matcher{{Kind: "cidr", Value: "203.0.113.1"}}, "destination set matcher 1: invalid CIDR"},
		"a one-label suffix":          {[]Matcher{{Kind: "domain_suffix", Value: "*.com"}}, "destination set matcher 1: domain suffix *.com must have at least two labels"},
		"the same member twice":       {[]Matcher{{Kind: "domain_suffix", Value: "Corp.Example."}, {Kind: "domain_suffix", Value: "corp.example"}}, `destination set lists domain_suffix "*.corp.example" more than once`},
		"the same CIDR twice":         {[]Matcher{{Kind: "cidr", Value: "203.0.113.7/24"}, {Kind: "cidr", Value: "203.0.113.0/24"}}, `destination set lists cidr "203.0.113.0/24" more than once`},
	}
	for name, tc := range rejected {
		if _, err := NormalizeDestinationSet(tc.matchers); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.wantErr, err)
		}
	}
}

func TestCompileWithInventoryRejectsMalformedDestinationSets(t *testing.T) {
	cases := map[string]struct {
		sets    map[string]DestinationSet
		wantErr string
	}{
		"an empty set ID":              {map[string]DestinationSet{"": {ComplianceRef: "a", Matchers: []Matcher{{Kind: "cidr", Value: "203.0.113.0/24"}}}}, `destination set ID "" is empty or has surrounding whitespace`},
		"a set ID with a blank":        {map[string]DestinationSet{" corp": {ComplianceRef: "a", Matchers: []Matcher{{Kind: "cidr", Value: "203.0.113.0/24"}}}}, `destination set ID " corp" is empty or has surrounding whitespace`},
		"a set without a confirmation": {map[string]DestinationSet{"corp": {Matchers: []Matcher{{Kind: "cidr", Value: "203.0.113.0/24"}}}}, `destination set "corp" needs compliance_ref`},
		"a blank confirmation":         {map[string]DestinationSet{"corp": {ComplianceRef: "  ", Matchers: []Matcher{{Kind: "cidr", Value: "203.0.113.0/24"}}}}, `destination set "corp" needs compliance_ref`},
		"a set without matchers":       {map[string]DestinationSet{"corp": {ComplianceRef: "a"}}, `destination set "corp": a destination set needs at least one matcher`},
	}
	for name, tc := range cases {
		inv := testInventory()
		inv.DestinationSets = tc.sets
		// No rule needs to use the set: an unused set that is not valid is still an invalid inventory.
		if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}}, inv); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.wantErr, err)
		}
	}
	// An inventory without sets stays valid, and a set nothing uses is not an error.
	if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}}, testInventory()); err != nil {
		t.Errorf("no sets: %v", err)
	}
	if _, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}}, setInventory()); err != nil {
		t.Errorf("an unused set: %v", err)
	}
}

func TestInventoryCloneCopiesDestinationSets(t *testing.T) {
	inv := setInventory()
	clone := inv.Clone()
	set := clone.DestinationSets["corp"]
	set.Matchers[0].Value = "changed"
	set.ComplianceRef = "changed"
	clone.DestinationSets["corp"] = set
	delete(clone.DestinationSets, "corp")
	if len(inv.DestinationSets) != 1 || inv.DestinationSets["corp"].Matchers[0].Value != "*.corp.example" || inv.DestinationSets["corp"].ComplianceRef != "approvals/destinations/corp" {
		t.Errorf("changing the clone changed the inventory: %+v", inv.DestinationSets)
	}
}
