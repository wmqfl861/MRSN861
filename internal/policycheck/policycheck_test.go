package policycheck

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wmqfl861/MRSN861/internal/inventory"
	"github.com/wmqfl861/MRSN861/internal/policy"
	"github.com/wmqfl861/MRSN861/internal/regions"
	"github.com/wmqfl861/MRSN861/internal/strictjson"
)

const (
	examples    = "../../examples"
	reviewCases = "../../docs/09-review/evidence-2026-12-03/cases"
	regionsFile = "../../configs/regions.json"
)

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return cliAs(t, "mrsn-policy-check", args...)
}

// cliAs runs the command under the given name: it is reached as mrsn-policy-check and as
// `mrsn policy`.
func cliAs(t *testing.T, name string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(name, args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// The command is reached under two names. Its usage names the one it was called as, and
// evaluate is the spelling the usage shows; eval is accepted as its short form.
func TestTheCommandNamesItselfAfterItsCaller(t *testing.T) {
	for _, name := range []string{"mrsn-policy-check", "mrsn policy"} {
		code, stdout, stderr := cliAs(t, name)
		if code != 2 || stdout != "" {
			t.Errorf("%s: without arguments: want exit 2 and nothing on stdout, got exit %d, stdout %q", name, code, stdout)
		}
		for _, want := range []string{"usage: " + name + " validate ", name + " evaluate ", "eval is the short spelling of evaluate"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("%s: usage must contain %q, got %q", name, want, stderr)
			}
		}
	}
	files := []string{filepath.Join(examples, "policy.json"), filepath.Join(examples, "context.json"), filepath.Join(examples, "destination.json")}
	_, short, _ := cli(t, append(append([]string{"eval"}, inventoryFlags...), files...)...)
	_, long, _ := cli(t, append(append([]string{"evaluate"}, inventoryFlags...), files...)...)
	if short == "" || short != long {
		t.Errorf("evaluate must be the same command as eval:\n%q\n%q", short, long)
	}
	if _, stdout, stderr := cli(t, "evaluate", filepath.Join(examples, "policy.json")); stderr == "" || !strings.Contains(stderr, "evaluate requires context.json and destination.json") {
		t.Errorf("evaluate without its files: want the usage error under its own name, got %q, stderr %q", stdout, stderr)
	}
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

var inventoryFlags = []string{"--inventory", filepath.Join(examples, "inventory.json"), "--regions", regionsFile}

// The one line the non-strict mode prints to stderr. It is spelled out here, independently of
// main.go, so that a change to the wording has to be made knowingly.
const noticeLine = "no inventory was supplied: unknown scope IDs are not checked; pass --inventory inventory.json --regions regions.json to check them"

// The shipped policy matches by destination set, and a set is defined by the inventory. The
// permissive mode has no inventory, so its cases read the same policy with every set rule
// written out: the matcher of the set (each shipped set has one) on the rule, with the set's
// compliance reference. That the shipped policy itself is refused there is
// TestPermissiveModeCannotResolveADestinationSet.
func policyWithoutSet(t *testing.T) string {
	t.Helper()
	var p policy.Policy
	if err := strictjson.Decode(mustRead(t, filepath.Join(examples, "policy.json")), &p); err != nil {
		t.Fatal(err)
	}
	var f inventory.File
	if err := strictjson.Decode(mustRead(t, filepath.Join(examples, "inventory.json")), &f); err != nil {
		t.Fatal(err)
	}
	sets := make(map[string]inventory.DestinationSet, len(f.DestinationSets))
	for _, set := range f.DestinationSets {
		sets[set.ID] = set
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Match.Kind != "set" {
			continue
		}
		set, ok := sets[r.Match.Value]
		if !ok || len(set.Matchers) != 1 {
			t.Fatalf("the shipped set %s has to exist and to have one matcher, to be written out on a rule", r.Match.Value)
		}
		// The protocol and port of the rule stay on the rule.
		r.Match.Kind, r.Match.Value = set.Matchers[0].Kind, set.Matchers[0].Value
		r.ComplianceRef = set.ComplianceRef
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, "policy.json", string(b))
}

func TestValidateExamples(t *testing.T) {
	for name, tc := range map[string]struct {
		args   []string
		stderr string
	}{
		"without inventory": {[]string{"validate", policyWithoutSet(t)}, noticeLine + "\n"},
		"with inventory":    {append(append([]string{"validate"}, inventoryFlags...), filepath.Join(examples, "policy.json")), ""},
	} {
		code, stdout, stderr := cli(t, tc.args...)
		if code != 0 || stdout != "policy valid\n" || stderr != tc.stderr {
			t.Errorf("%s: want exit 0, stdout %q and stderr %q, got exit %d, stdout %q, stderr %q", name, "policy valid\n", tc.stderr, code, stdout, stderr)
		}
	}
}

// A destination set is defined by the inventory. The permissive mode cannot resolve it and says
// so for the rule, before its usual notice.
func TestPermissiveModeCannotResolveADestinationSet(t *testing.T) {
	code, stdout, stderr := cli(t, "validate", filepath.Join(examples, "policy.json"))
	want := `invalid policy: rule cn-own-service-via-hk: destination set "corp-services" cannot be resolved without an inventory` + "\n" + noticeLine + "\n"
	if code != 2 || stdout != "" || stderr != want {
		t.Fatalf("want exit 2 and stderr %q, got exit %d, stdout %q, stderr %q", want, code, stdout, stderr)
	}
}

// With the inventory the set resolves, and the rule behaves as if its matchers were written out.
func TestEvalWithADestinationSet(t *testing.T) {
	context := writeFile(t, "context.json", `{"device_id":"cn-server-01"}`)
	eval := func(destination string) (int, string, string) {
		return cli(t, append(append([]string{"eval"}, inventoryFlags...), filepath.Join(examples, "policy.json"), context, writeFile(t, "destination.json", destination))...)
	}
	// The shipped policy has a rule with a protocol/port predicate, so a destination names both.
	code, stdout, stderr := eval(`{"domain":"api.corp.example","protocol":"tcp","port":443}`)
	want := policy.Decision{
		Action:         policy.Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: "hk-egress-02", FailureMode: "FAIL_CLOSED", IPv6Mode: "BLOCK"},
		RuleIDs:        []string{"cn-own-service-via-hk"},
		Reason:         "destination rule: narrowest scope, then most specific match",
		ScopeKind:      "region",
		DestinationSet: "corp-services",
	}
	var got policy.Decision
	if err := json.Unmarshal([]byte(stdout), &got); code != 0 || err != nil || stderr != "" || !reflect.DeepEqual(got, want) {
		t.Fatalf("a member of the set: want exit 0 and %+v, got exit %d, %+v, %v, stderr %q", want, code, got, err, stderr)
	}
	// Outside the set the region has no rule: the policy default applies.
	code, stdout, stderr = eval(`{"domain":"other.example","protocol":"tcp","port":443}`)
	var outside policy.Decision
	if err := json.Unmarshal([]byte(stdout), &outside); code != 0 || err != nil || stderr != "" || outside.Action.Kind != "direct" || len(outside.RuleIDs) != 0 {
		t.Fatalf("outside the set: want the policy default, got exit %d, %+v, %v, stderr %q", code, outside, err, stderr)
	}
	// A set the inventory does not define is a validation error, whichever command asks.
	unknown := writeFile(t, "policy.json", `{"version":1,"default":{"kind":"deny"},"rules":[
	 {"id":"r","effect":"deny","scope":{"kind":"global"},"match":{"kind":"set","value":"nope"}}]}`)
	for _, cmd := range [][]string{{"validate", unknown}, {"eval", unknown, context, writeFile(t, "destination.json", `{"domain":"x.example","protocol":"tcp","port":443}`)}} {
		if code, stdout, stderr := cli(t, append(append([]string{cmd[0]}, inventoryFlags...), cmd[1:]...)...); code != 2 || stdout != "" || stderr != `invalid policy: rule r: destination set "nope" is not in the inventory`+"\n" {
			t.Errorf("%s: want exit 2 and an unknown-set error, got exit %d, stdout %q, stderr %q", cmd[0], code, stdout, stderr)
		}
	}
}

func TestEvalExample(t *testing.T) {
	// The rule matches by destination set, and the decision names the set: that is the tag the
	// egress selector needs for the gateway.
	want := policy.Decision{
		Action:         policy.Action{Kind: "egress", Gateway: "hk-egress-01", FailureMode: "FAIL_CLOSED", IPv6Mode: "BLOCK"},
		RuleIDs:        []string{"hk-device-pinned"},
		Reason:         "destination rule: narrowest scope, then most specific match",
		ScopeKind:      "device",
		DestinationSet: "docs-cidr",
	}
	var strict, permissive policy.Decision
	for _, tc := range []struct {
		name   string
		flags  []string
		policy string
		set    string
		stderr string
	}{
		// The written-out rule of the permissive mode names no set.
		{"without inventory", nil, policyWithoutSet(t), "", noticeLine + "\n"},
		{"with inventory", inventoryFlags, filepath.Join(examples, "policy.json"), "docs-cidr", ""},
	} {
		files := []string{tc.policy, filepath.Join(examples, "context.json"), filepath.Join(examples, "destination.json")}
		code, stdout, stderr := cli(t, append(append([]string{"eval"}, tc.flags...), files...)...)
		var got policy.Decision
		if err := json.Unmarshal([]byte(stdout), &got); err != nil {
			t.Fatalf("%s: stdout is not a decision: %v\n%s", tc.name, err, stdout)
		}
		expect := want
		expect.DestinationSet = tc.set
		if code != 0 || stderr != tc.stderr || !reflect.DeepEqual(got, expect) {
			t.Errorf("%s: want exit 0, %+v and stderr %q, got exit %d, %+v, stderr %q", tc.name, expect, tc.stderr, code, got, stderr)
		}
		if !strings.HasPrefix(stdout, "{\n  \"action\": {\n") {
			t.Errorf("%s: output must stay indented JSON, got %q", tc.name, stdout)
		}
		if tc.set == "" {
			permissive = got
		} else {
			strict = got
		}
	}
	// A rule that matches by set answers what the same matchers answer when they are written
	// out. The notice is the other difference between the two modes, and it goes to stderr.
	strict.DestinationSet = ""
	if !reflect.DeepEqual(strict, permissive) {
		t.Errorf("the decision must be the same with and without an inventory, apart from the destination set:\nstrict     %+v\npermissive %+v", strict, permissive)
	}
}

func TestEvalRejectsDestinationWithoutProtocolAndPort(t *testing.T) {
	// The example policy has a rule with a protocol/port predicate, so both fields are required.
	destination := writeFile(t, "destination.json", `{"domain":"api.corp.example"}`)
	code, stdout, stderr := cli(t, "eval", policyWithoutSet(t), filepath.Join(examples, "context.json"), destination)
	want := "evaluation failed: destination needs both protocol and port: this policy has protocol or port predicates\n" + noticeLine + "\n"
	if code != 2 || stdout != "" || stderr != want {
		t.Fatalf("want exit 2 and stderr %q, got exit %d, stdout %q, stderr %q", want, code, stdout, stderr)
	}
}

func TestEvalValidatesLiteralDestinations(t *testing.T) {
	policyPath := writeFile(t, "policy.json", `{"version":1,"default":{"kind":"deny"},"rules":[
	 {"id":"fixture-cidr","effect":"deny","scope":{"kind":"global"},"match":{"kind":"cidr","value":"192.0.2.0/24"}}]}`)
	contextPath := writeFile(t, "context.json", `{}`)
	destination := writeFile(t, "destination.json", `{"ip":"192.0.2.7"}`)
	code, stdout, stderr := cli(t, "eval", policyPath, contextPath, destination)
	var decision policy.Decision
	if err := json.Unmarshal([]byte(stdout), &decision); code != 0 || err != nil || decision.Action.Kind != "deny" || !reflect.DeepEqual(decision.RuleIDs, []string{"fixture-cidr"}) {
		t.Fatalf("want a deny from fixture-cidr, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	for _, doc := range []string{`{"domain":"192.0.2.7"}`, `{"domain":"192.0.2.7","ip":"192.0.2.8"}`} {
		destination := writeFile(t, "destination.json", doc)
		if code, stdout, stderr := cli(t, "eval", policyPath, contextPath, destination); code != 2 || stdout != "" || !strings.HasPrefix(stderr, "evaluation failed:") {
			t.Errorf("%s: want exit 2 and no decision, got exit %d, stdout %q, stderr %q", doc, code, stdout, stderr)
		}
	}
}

// Without an inventory the policy compiles permissively and an unknown scope ID passes. That
// stays as it is, but it must be visible: exactly one line on stderr, after the result or the
// error, and nothing on stdout.
func TestNonStrictModeAnnouncesItself(t *testing.T) {
	unknownScope := writeFile(t, "typo.json", `{"version":1,"default":{"kind":"direct"},"rules":[
	 {"id":"typo","effect":"deny","scope":{"kind":"region","id":"HONGKONG-TYPO"},"match":{"kind":"any"}}]}`)
	invalid := writeFile(t, "invalid.json", `{"version":1,"default":{"kind":"direct"},"rules":[
	 {"id":"typo","effect":"deny","scope":{"kind":"region","id":"HONGKONG-TYPO"},"match":{"kind":"any"}},
	 {"id":"bad","effect":"deny","scope":{"kind":"device","id":"d"},"match":{"kind":"regex","value":".*"}}]}`)
	cases := map[string]struct {
		args     []string
		wantCode int
		wantOut  string
		wantErr  string
	}{
		"validate": {[]string{"validate", policyWithoutSet(t)}, 0, "policy valid\n", noticeLine + "\n"},
		"validate a policy with an unknown scope ID": {[]string{"validate", unknownScope}, 0, "policy valid\n", noticeLine + "\n"},
		"validate an invalid policy":                 {[]string{"validate", invalid}, 2, "", "invalid policy: rule bad: unsupported matcher \"regex\"\n" + noticeLine + "\n"},
	}
	for name, tc := range cases {
		code, stdout, stderr := cli(t, tc.args...)
		if code != tc.wantCode || stdout != tc.wantOut || stderr != tc.wantErr {
			t.Errorf("%s: want exit %d, stdout %q and stderr %q, got exit %d, stdout %q, stderr %q", name, tc.wantCode, tc.wantOut, tc.wantErr, code, stdout, stderr)
		}
	}
}

// The notice belongs to a policy that was compiled without an inventory. A command that never
// gets that far prints only its own error.
func TestNoNoticeWhenNothingIsCompiled(t *testing.T) {
	policyPath := filepath.Join(examples, "policy.json")
	cases := map[string][]string{
		"no arguments":                {},
		"unknown command":             {"check", policyPath},
		"validate without a file":     {"validate"},
		"inventory without regions":   {"validate", "--inventory", filepath.Join(examples, "inventory.json"), policyPath},
		"unreadable policy":           {"validate", filepath.Join(t.TempDir(), "missing.json")},
		"duplicate key in the policy": {"validate", filepath.Join(reviewCases, "dupkey.json")},
	}
	for name, args := range cases {
		code, _, stderr := cli(t, args...)
		if code != 2 || strings.Contains(stderr, noticeLine) {
			t.Errorf("%s: want exit 2 without the notice, got exit %d, stderr %q", name, code, stderr)
		}
	}
}

func TestEvalWithInventoryChecksTheContext(t *testing.T) {
	policyPath := filepath.Join(examples, "policy.json")
	destination := filepath.Join(examples, "destination.json")
	eval := func(flags []string, context string) (int, string, string) {
		return cli(t, append(append(append([]string{"eval"}, flags...), policyPath, writeFile(t, "context.json", context)), destination)...)
	}
	rejected := map[string]struct{ context, wantErr string }{
		"an unknown device":                {`{"device_id":"hk-server-99","region":"HK"}`, `invalid context: device "hk-server-99" is not in the inventory`},
		"a policy class as region":         {`{"device_id":"hk-server-02","region":"HONG_KONG"}`, `invalid context: region "HONG_KONG" is not in the inventory`},
		"an unknown group":                 {`{"device_id":"hk-server-02","region":"HK","groups":["servers","root"]}`, `invalid context: group "root" is not in the inventory`},
		"a device in another region":       {`{"device_id":"hk-server-02","region":"US"}`, `invalid context: device "hk-server-02" is in region HK, not "US"`},
		"a device in a group it is not in": {`{"device_id":"hk-egress-01","region":"HK","groups":["servers"]}`, `invalid context: device "hk-egress-01" is not in group "servers"`},
	}
	for name, tc := range rejected {
		code, stdout, stderr := eval(inventoryFlags, tc.context)
		if code != 2 || stdout != "" || stderr != tc.wantErr+"\n" {
			t.Errorf("%s: want exit 2 and stderr %q, got exit %d, stdout %q, stderr %q", name, tc.wantErr+"\n", code, stdout, stderr)
		}
	}
	accepted := map[string]string{
		"a region code in lower case":         `{"device_id":"hk-server-02","region":"hk","groups":["servers"]}`,
		"a context without device and groups": `{"region":"HK"}`,
		"only the device":                     `{"device_id":"hk-server-02"}`,
		"only a gateway":                      `{"device_id":"hk-egress-01"}`,
	}
	var full string
	for name, context := range accepted {
		code, stdout, stderr := eval(inventoryFlags, context)
		if code != 0 || stdout == "" || stderr != "" {
			t.Errorf("%s: want exit 0 and a decision, got exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
		if name == "only the device" {
			full = stdout
		}
	}
	// The inventory completes the context of a known device, so naming the device alone
	// evaluates exactly what the device's region and groups evaluate to.
	if code, stdout, stderr := eval(inventoryFlags, `{}`); code != 0 || full == "" || stdout == full {
		t.Errorf("without the device the decision differs; got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	// Without an inventory there is nothing to check the context against; that path says so.
	context := writeFile(t, "context.json", `{"device_id":"hk-server-99","region":"HK"}`)
	if code, _, stderr := cli(t, "eval", policyWithoutSet(t), context, destination); code != 0 || stderr != noticeLine+"\n" {
		t.Errorf("without inventory: want exit 0 and only the notice on stderr, got exit %d, stderr %q", code, stderr)
	}
}

// A context that names only the device must still meet the deny rules of the groups the inventory
// puts it in. Otherwise the strict mode would answer allow where the device is denied.
func TestEvalAppliesTheGroupsOfADeviceTheContextDidNotName(t *testing.T) {
	policyPath := writeFile(t, "policy.json", `{"version":1,"default":{"kind":"direct"},"rules":[
	 {"id":"servers-deny","effect":"deny","scope":{"kind":"group","id":"servers"},"match":{"kind":"domain_suffix","value":"*.denied.example"}},
	 {"id":"hk-deny","effect":"deny","scope":{"kind":"region","id":"HK"},"match":{"kind":"domain_suffix","value":"*.blocked.example"}}]}`)
	destination := writeFile(t, "destination.json", `{"domain":"a.denied.example"}`)
	for name, context := range map[string]string{
		"the device only":           `{"device_id":"hk-server-02"}`,
		"device, region and groups": `{"device_id":"hk-server-02","region":"HK","groups":["servers"]}`,
	} {
		code, stdout, stderr := cli(t, "eval", "--inventory", filepath.Join(examples, "inventory.json"), "--regions", regionsFile, policyPath, writeFile(t, "context.json", context), destination)
		var decision policy.Decision
		if err := json.Unmarshal([]byte(stdout), &decision); code != 0 || err != nil || decision.Action.Kind != "deny" || decision.ScopeKind != "group" || !reflect.DeepEqual(decision.RuleIDs, []string{"servers-deny"}) {
			t.Errorf("%s: want a deny by the group rule, got exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
	// A gateway is in no group: the group rule does not reach it.
	destination = writeFile(t, "destination.json", `{"domain":"a.denied.example"}`)
	code, stdout, stderr := cli(t, "eval", "--inventory", filepath.Join(examples, "inventory.json"), "--regions", regionsFile, policyPath, writeFile(t, "context.json", `{"device_id":"hk-egress-01"}`), destination)
	var decision policy.Decision
	if err := json.Unmarshal([]byte(stdout), &decision); code != 0 || err != nil || decision.Action.Kind != "direct" {
		t.Errorf("hk-egress-01 is not in servers: want the policy default, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestValidateRejectsSameScopeConflictFromTheReview(t *testing.T) {
	// The review's file predates compliance_ref and is rejected for that first; the compiler
	// reports one error at a time, per-rule checks before cross-rule checks.
	code, stdout, stderr := cli(t, "validate", filepath.Join(reviewCases, "conflict.json"))
	if code != 2 || stdout != "" || !strings.HasPrefix(stderr, "invalid policy: ") {
		t.Fatalf("want exit 2 and a validation error, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	// With the compliance references in place, the conflict itself is what validation reports.
	sameConflict := writeFile(t, "conflict.json", `{"version":1,"default":{"kind":"direct"},"approved_gateways":["us","jp"],"rules":[
	 {"id":"a","effect":"allow","compliance_ref":"approval/1","scope":{"kind":"region","id":"HK"},"match":{"kind":"domain_suffix","value":"*.example.com"},"action":{"kind":"egress","gateway":"us"}},
	 {"id":"b","effect":"allow","compliance_ref":"approval/1","scope":{"kind":"region","id":"HK"},"match":{"kind":"domain_suffix","value":"*.example.com"},"action":{"kind":"egress","gateway":"jp"}}]}`)
	code, stdout, stderr = cli(t, "validate", sameConflict)
	if code != 2 || stdout != "" || !strings.Contains(stderr, "invalid policy: policy conflict: rules a and b select different actions for the same destinations in region HK scope") {
		t.Fatalf("want exit 2 and a policy conflict, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// The review's command-line case: a duplicated key made eval answer direct although the
// first spelling says deny.
func TestReviewDuplicateKeyCaseIsRejected(t *testing.T) {
	duplicate := filepath.Join(reviewCases, "dupkey.json")
	code, stdout, stderr := cli(t, "validate", duplicate)
	if code != 2 || stdout != "" || !strings.Contains(stderr, `parse `+duplicate+`: duplicate key "default" in $`) {
		t.Fatalf("validate: want exit 2 and a duplicate key error, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, stderr = cli(t, "eval", duplicate, filepath.Join(reviewCases, "ctx.json"), filepath.Join(reviewCases, "dest.json"))
	if code != 2 || stdout != "" || !strings.Contains(stderr, `duplicate key "default" in $`) {
		t.Fatalf("eval: want exit 2 and a duplicate key error, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestStrictJSONRejectsDuplicateKeys(t *testing.T) {
	rejected := map[string]struct{ doc, wantErr string }{
		"top level":                 {`{"a":1,"a":1}`, `duplicate key "a" in $`},
		"nested in an array entry":  {`{"list":[{"name":"x","name":"x"}]}`, `duplicate key "name" in $.list[0]`},
		"escaped spelling of a key": {`{"a":1,"\u0061":1}`, `duplicate key "a" in $`},
		"empty key twice":           {`{"":1,"":1}`, `duplicate key "" in $`},
		"differs only by case":      {`{"name":"x","Name":"x"}`, `key "Name" in $ differs only by case from "name"`},
	}
	for name, tc := range rejected {
		var v any
		err := strictjson.Decode([]byte(tc.doc), &v)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.wantErr, err)
		}
	}
	accepted := map[string]string{
		"same key in different objects": `{"a":{"kind":"x"},"b":{"kind":"y"},"c":[{"kind":1},{"kind":2}]}`,
		"empty object and array":        `{"a":{},"b":[]}`,
		"scalars and null":              `{"a":null,"b":true,"c":1.5,"d":"x"}`,
		"array of arrays":               `{"a":[[[1],[2]],{"b":[3]}]}`,
	}
	for name, doc := range accepted {
		var v any
		if err := strictjson.Decode([]byte(doc), &v); err != nil {
			t.Errorf("%s: must be accepted: %v", name, err)
		}
	}
	for _, doc := range []string{`{"a":`, `{} {}`, `{} trailing`} {
		var v any
		if err := strictjson.Decode([]byte(doc), &v); err == nil {
			t.Errorf("want a parse error for %q", doc)
		}
	}
}

// A flag that is passed with an empty value is not a flag that was left out. An automation that
// passes an empty variable must get an error, not the permissive mode and its exit status 0 for
// a policy nobody checked.
func TestAnEmptyPathFlagIsAnError(t *testing.T) {
	policyPath := filepath.Join(examples, "policy.json")
	cases := map[string]struct {
		args    []string
		wantErr string
	}{
		"an empty inventory path":                   {[]string{"validate", "--inventory", "", policyPath}, "--inventory needs a path"},
		"an empty regions path":                     {[]string{"validate", "--regions", "", policyPath}, "--regions needs a path"},
		"an inventory path that is only a blank":    {[]string{"validate", "--inventory", " ", "--regions", regionsFile, policyPath}, "--inventory needs a path"},
		"both paths empty":                          {[]string{"validate", "--inventory=", "--regions=", policyPath}, "--inventory needs a path"},
		"an empty regions path beside an inventory": {[]string{"validate", "--inventory", filepath.Join(examples, "inventory.json"), "--regions", "", policyPath}, "--regions needs a path"},
	}
	for name, tc := range cases {
		code, stdout, stderr := cli(t, tc.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tc.wantErr) {
			t.Errorf("%s: want exit 2 and stderr containing %q, got exit %d, stdout %q, stderr %q", name, tc.wantErr, code, stdout, stderr)
		}
		if strings.Contains(stderr, noticeLine) {
			t.Errorf("%s: nothing was compiled, so the notice must not appear: %q", name, stderr)
		}
	}
}

// A document that is JSON null is not an empty document: it decodes into a struct without an
// error and leaves it zero. A context written as null, by an upstream lookup that found no
// device, would have been evaluated as a context of no scope, in the strict mode too. Every input
// document of the commands has to be an object, and anything else gets the same error whatever it
// is: null, an empty file, an array, a string or a number.
func TestADocumentThatIsNotAnObjectIsAnError(t *testing.T) {
	destination := filepath.Join(examples, "destination.json")
	for _, doc := range []string{"null", " null\n", "", " \t\r\n", "[]", `"hk-server-02"`, "123"} {
		want := func(path string) string { return "parse " + path + ": the document must be a JSON object\n" }
		// A context, in the permissive and in the strict mode.
		context := writeFile(t, "context.json", doc)
		for _, strict := range []bool{false, true} {
			args := []string{"eval"}
			policyPath := policyWithoutSet(t)
			stderrWant := want(context) + noticeLine + "\n" // the permissive mode prints its notice
			if strict {
				args = append(args, inventoryFlags...)
				policyPath = filepath.Join(examples, "policy.json")
				stderrWant = want(context)
			}
			code, stdout, stderr := cli(t, append(append(args, policyPath, context), destination)...)
			if code != 2 || stdout != "" || stderr != stderrWant {
				t.Errorf("context %q, strict %v: want exit 2 and stderr %q, got exit %d, stdout %q, stderr %q", doc, strict, stderrWant, code, stdout, stderr)
			}
		}
		// A policy, and a destination. A policy that cannot be read fails before anything is
		// compiled, so the permissive mode prints no notice for it.
		policyPath := writeFile(t, "policy.json", doc)
		if code, stdout, stderr := cli(t, "validate", policyPath); code != 2 || stdout != "" || stderr != want(policyPath) {
			t.Errorf("policy %q: want exit 2 and the object error, got exit %d, stdout %q, stderr %q", doc, code, stdout, stderr)
		}
		destinationPath := writeFile(t, "destination.json", doc)
		if code, stdout, stderr := cli(t, append(append([]string{"eval"}, inventoryFlags...), filepath.Join(examples, "policy.json"), filepath.Join(examples, "context.json"), destinationPath)...); code != 2 || stdout != "" || stderr != want(destinationPath) {
			t.Errorf("destination %q: want exit 2 and the object error, got exit %d, stdout %q, stderr %q", doc, code, stdout, stderr)
		}
	}
	// The empty object stays what it was: a context of no scope.
	empty := writeFile(t, "context.json", `{}`)
	if code, stdout, stderr := cli(t, append(append([]string{"eval"}, inventoryFlags...), filepath.Join(examples, "policy.json"), empty, destination)...); code != 0 || stdout == "" {
		t.Errorf("an empty context object: want exit 0 and a decision, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// A context object may keep its shape while a lookup inside it found nothing and wrote null.
// JSON null decodes into a string field without an error and leaves it empty: the device was
// dropped from the context without a word, and in the strict mode too the command answered from
// the global rules and the default. A context contains no null at all. A scope is left out by
// leaving its field out, which is what the empty object and the preview of no scope rely on.
func TestANullInsideAContextIsAnError(t *testing.T) {
	destination := filepath.Join(examples, "destination.json")
	for _, doc := range []string{`{"device_id":null}`, `{ "device_id" : null , "region": "HK" }`, `{"region":null}`, `{"groups":null}`, `{"groups":["servers",null]}`} {
		context := writeFile(t, "context.json", doc)
		for _, strict := range []bool{false, true} {
			args := []string{"eval"}
			policyPath := policyWithoutSet(t)
			if strict {
				args = append(args, inventoryFlags...)
				policyPath = filepath.Join(examples, "policy.json")
			}
			code, stdout, stderr := cli(t, append(append(args, policyPath, context), destination)...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, "parse "+context+": the context contains null") {
				t.Errorf("%s, strict %v: want exit 2 and a null error, got exit %d, stdout %q, stderr %q", doc, strict, code, stdout, stderr)
			}
		}
	}
	// A device ID that merely spells the word is a string, and a context without the field is a
	// context without the scope, as before.
	if code, _, stderr := cli(t, append(append([]string{"eval"}, inventoryFlags...), filepath.Join(examples, "policy.json"), writeFile(t, "context.json", `{"device_id":"null"}`), destination)...); code != 2 || !strings.Contains(stderr, `device "null" is not in the inventory`) {
		t.Errorf("a device ID of the word null is an unknown device, got exit %d, stderr %q", code, stderr)
	}
	for _, doc := range []string{`{}`, `{"region":"HK"}`} {
		if code, stdout, stderr := cli(t, append(append([]string{"eval"}, inventoryFlags...), filepath.Join(examples, "policy.json"), writeFile(t, "context.json", doc), destination)...); code != 0 || stdout == "" {
			t.Errorf("%s: want exit 0 and a decision, got exit %d, stdout %q, stderr %q", doc, code, stdout, stderr)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	policyPath := filepath.Join(examples, "policy.json")
	cases := map[string]struct {
		args    []string
		wantErr string
	}{
		"no arguments":                    {[]string{}, "usage: mrsn-policy-check"},
		"unknown command":                 {[]string{"check", policyPath}, `unknown command "check"`},
		"unknown command asking for help": {[]string{"check", "--help"}, `unknown command "check"`},
		"validate without a file":         {[]string{"validate"}, "usage: mrsn-policy-check"},
		"validate with a spare file":      {[]string{"validate", policyPath, policyPath}, "usage: mrsn-policy-check"},
		"eval without destination":        {[]string{"eval", policyPath, policyPath}, "eval requires context.json and destination.json"},
		"inventory without regions":       {[]string{"validate", "--inventory", filepath.Join(examples, "inventory.json"), policyPath}, "--inventory requires --regions"},
		"regions without inventory":       {[]string{"validate", "--regions", regionsFile, policyPath}, "--regions is only used together with --inventory"},
		"unknown flag":                    {[]string{"validate", "--bogus", policyPath}, "flag provided but not defined"},
		"help after a file is a file":     {[]string{"validate", policyPath, "--help"}, "usage: mrsn-policy-check"},
		"a file called help":              {[]string{"validate", "help"}, "read help"},
		"missing policy file":             {[]string{"validate", filepath.Join(t.TempDir(), "missing.json")}, "read "},
	}
	for name, tc := range cases {
		code, stdout, stderr := cli(t, tc.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tc.wantErr) {
			t.Errorf("%s: want exit 2 and stderr containing %q, got exit %d, stdout %q, stderr %q", name, tc.wantErr, code, stdout, stderr)
		}
	}
}

// Asking for help is not a usage error. Under either name, help is the usage on stdout and exit
// 0: `help` before the verb, and `-h` or `--help` before the verb or among the flags after it.
// A verb the command does not have is refused with the help flag as without it, because the verb
// is read before any flag is: help cannot tell a misspelt verb from a right one. After the first
// file, a `--help` is a file name, and a file may be called help.
func TestHelpIsOnStdoutAndIsNotAUsageError(t *testing.T) {
	asks := map[string][]string{
		"the short flag": {"-h"},
		"the long flag":  {"--help"},
		"the word":       {"help"},
		"after validate": {"validate", "--help"},
		"after evaluate": {"evaluate", "-h"},
		"after eval":     {"eval", "-h"},
		"after a flag":   {"evaluate", "--inventory", "inventory.json", "-h"},
	}
	for _, name := range []string{"mrsn-policy-check", "mrsn policy"} {
		for ask, args := range asks {
			if code, stdout, stderr := cliAs(t, name, args...); code != 0 || stdout != usageFor(name)+"\n" || stderr != "" {
				t.Errorf("%s, help %s: want the usage on stdout and exit 0, got exit %d, stdout %q, stderr %q", name, ask, code, stdout, stderr)
			}
		}
		for _, verb := range []string{"check", "Validate", "evaluat"} {
			if code, stdout, stderr := cliAs(t, name, verb, "--help"); code != 2 || stdout != "" || stderr != `unknown command "`+verb+`"`+"\n" {
				t.Errorf("%s %s --help: want the unknown verb refused as without the flag, got exit %d, stdout %q, stderr %q", name, verb, code, stdout, stderr)
			}
		}
	}
}

func TestValidateWithInventoryChecksScopeIDsAndGateways(t *testing.T) {
	policyWith := func(rules string) string {
		return writeFile(t, "policy.json", `{"version":1,"default":{"kind":"direct"},"rules":[`+rules+`]}`)
	}
	cases := map[string]struct {
		rules   string
		wantErr string
	}{
		"a policy class is not a region code": {
			`{"id":"typo","effect":"deny","scope":{"kind":"region","id":"HONG_KONG"},"match":{"kind":"any"}}`,
			`invalid policy: rule typo: region scope ID "HONG_KONG" is not in the inventory`},
		"an unknown device": {
			`{"id":"typo","effect":"deny","scope":{"kind":"device","id":"hk-server-99"},"match":{"kind":"any"}}`,
			`invalid policy: rule typo: device scope ID "hk-server-99" is not in the inventory`},
		"a gateway without the EGRESS role": {
			`{"id":"r","effect":"allow","scope":{"kind":"global"},"match":{"kind":"any"},"action":{"kind":"egress","gateway":"us-egress-01"},"compliance_ref":"approval/1"}`,
			`invalid policy: rule r: egress gateway "us-egress-01" is not approved`},
	}
	for name, tc := range cases {
		path := policyWith(tc.rules)
		code, stdout, stderr := cli(t, append(append([]string{"validate"}, inventoryFlags...), path)...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tc.wantErr) {
			t.Errorf("%s with inventory: want exit 2 and stderr containing %q, got exit %d, stdout %q, stderr %q", name, tc.wantErr, code, stdout, stderr)
		}
	}
	// Without an inventory there is nothing to check against, and the CLI keeps that behavior.
	if code, stdout, _ := cli(t, "validate", policyWith(cases["an unknown device"].rules)); code != 0 || stdout != "policy valid\n" {
		t.Errorf("without inventory: want exit 0, got exit %d, stdout %q", code, stdout)
	}
}

func TestInventoryAndRegionFilesAreReadStrictly(t *testing.T) {
	policyPath := filepath.Join(examples, "policy.json")
	cases := map[string]struct {
		flags   []string
		wantErr string
	}{
		"inventory lists regions, which belong to the registry": {
			[]string{"--inventory", writeFile(t, "regions-in-inventory.json", `{"version":1,"regions":["HK"],"devices":["hk-server-02"]}`), "--regions", regionsFile},
			`unknown field "regions"`},
		"unsupported inventory version": {
			[]string{"--inventory", writeFile(t, "version.json", `{"version":2,"devices":[]}`), "--regions", regionsFile},
			"unsupported inventory version 2"},
		"duplicate key in the inventory": {
			[]string{"--inventory", writeFile(t, "duplicate.json", `{"version":1,"devices":[],"devices":[]}`), "--regions", regionsFile},
			`duplicate key "devices" in $`},
		"duplicate key in the region registry": {
			[]string{"--inventory", filepath.Join(examples, "inventory.json"), "--regions", writeFile(t, "regions.json", `{"version":1,"regions":[],"regions":[]}`)},
			`duplicate key "regions" in $`},
		"case-variant key in the region registry": {
			[]string{"--inventory", filepath.Join(examples, "inventory.json"), "--regions", writeFile(t, "regions.json", `{"version":1,"regions":[{"code":"XX","name":"Example","Name":"Example","country_code":"XX","policy_class":"OVERSEAS"}]}`)},
			`key "Name" in $.regions[0] differs only by case from "name"`},
		"missing region registry": {
			[]string{"--inventory", filepath.Join(examples, "inventory.json"), "--regions", filepath.Join(t.TempDir(), "missing.json")},
			"read "},
	}
	for name, tc := range cases {
		code, stdout, stderr := cli(t, append(append([]string{"validate"}, tc.flags...), policyPath)...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tc.wantErr) {
			t.Errorf("%s: want exit 2 and stderr containing %q, got exit %d, stdout %q, stderr %q", name, tc.wantErr, code, stdout, stderr)
		}
	}
}

// The inventory is checked when it is read, before any policy is compiled: a device in a region
// that does not exist would make every rule of its real region not apply to it.
func TestValidateReportsAnInvalidInventory(t *testing.T) {
	path := writeFile(t, "inventory.json", `{"version":1,"devices":[{"id":"hk-server-02","region":"HONG_KONG","roles":["PEER"]}]}`)
	code, stdout, stderr := cli(t, "validate", "--inventory", path, "--regions", regionsFile, filepath.Join(examples, "policy.json"))
	want := `invalid inventory ` + path + `: device "hk-server-02": region "HONG_KONG" is not in the region registry` + "\n"
	if code != 2 || stdout != "" || stderr != want {
		t.Fatalf("want exit 2 and stderr %q, got exit %d, stdout %q, stderr %q", want, code, stdout, stderr)
	}
}

// The strict mode also checks that an egress rule can be used at all: a device of its scope must
// be granted the gateway, primary and backup alike. Without an inventory there are no grants to
// check against, and the permissive compile keeps accepting the rule.
func TestValidateWithInventoryChecksEgressGrants(t *testing.T) {
	// The gateway list is what the permissive compile approves; the strict compile takes the
	// gateways from the inventory.
	policyWith := func(device, action string) string {
		return writeFile(t, "policy.json", `{"version":1,"default":{"kind":"deny"},"approved_gateways":["hk-egress-01","hk-egress-02"],"rules":[
		 {"id":"r","effect":"allow","scope":{"kind":"device","id":"`+device+`"},"match":{"kind":"domain_suffix","value":"*.example.com"},
		  "action":{"kind":"egress",`+action+`},"compliance_ref":"approval/1"}]}`)
	}
	cases := map[string]struct{ device, action, wantErr string }{
		"an ungranted backup gateway": {"hk-server-02", `"gateway":"hk-egress-01","backup_gateway":"hk-egress-02"`,
			`invalid policy: rule r: device "hk-server-02" is not authorized to use backup egress gateway "hk-egress-02"`},
		"a device that is granted nothing": {"hk-egress-01", `"gateway":"hk-egress-02"`,
			`invalid policy: rule r: device "hk-egress-01" is not authorized to use egress gateway "hk-egress-02"`},
	}
	for name, tc := range cases {
		path := policyWith(tc.device, tc.action)
		code, stdout, stderr := cli(t, "validate", "--inventory", filepath.Join(examples, "inventory.json"), "--regions", regionsFile, path)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tc.wantErr) {
			t.Errorf("%s: want exit 2 and stderr containing %q, got exit %d, stdout %q, stderr %q", name, tc.wantErr, code, stdout, stderr)
		}
		if code, stdout, stderr := cli(t, "validate", path); code != 0 || stdout != "policy valid\n" {
			t.Errorf("%s without inventory: want exit 0 and a valid policy, got exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
	// A granted pair compiles in the strict mode.
	path := policyWith("hk-server-02", `"gateway":"hk-egress-01"`)
	if code, stdout, stderr := cli(t, "validate", "--inventory", filepath.Join(examples, "inventory.json"), "--regions", regionsFile, path); code != 0 || stdout != "policy valid\n" || stderr != "" {
		t.Errorf("a granted pair: want exit 0 and a valid policy, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// Every egress rule of the shipped policy matches by destination set. A gateway is tagged with
// the sets it accepts, so a rule with explicit matchers would send its traffic under no set the
// gateway lists. The compiler does not compare such a rule with the sets of its gateway; the
// example must not show the form.
func TestShippedPolicyMatchesEveryEgressRuleBySet(t *testing.T) {
	var p policy.Policy
	if err := strictjson.Decode(mustRead(t, filepath.Join(examples, "policy.json")), &p); err != nil {
		t.Fatal(err)
	}
	egress := 0
	for _, r := range p.Rules {
		if r.Effect != "allow" || r.Action.Kind != "egress" {
			continue
		}
		egress++
		if r.Match.Kind != "set" {
			t.Errorf("rule %s routes through a gateway without matching by a destination set", r.ID)
		}
	}
	if egress == 0 {
		t.Fatal("the shipped policy must have egress rules")
	}
}

// The shipped inventory drives the strict commands in CI. It has to name every scope the shipped
// policy uses and every gateway the policy routes through.
func TestShippedInventoryCoversTheShippedPolicy(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(examples, "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := inventory.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := regions.Load(mustRead(t, regionsFile))
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New(f, reg)
	if err != nil {
		t.Fatal(err)
	}
	var p policy.Policy
	if err := strictjson.Decode(mustRead(t, filepath.Join(examples, "policy.json")), &p); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.CompileWithInventory(p, inv.PolicyInventory()); err != nil {
		t.Fatalf("the shipped policy does not compile against the shipped inventory: %v", err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
