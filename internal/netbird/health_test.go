package netbird

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	// Documents GET /api/instance/version; the server reports releases without a "v".
	recordedVersion = `{"management_current_version":"0.84.1","dashboard_available_version":"2.15.0","management_available_version":"0.84.1","management_update_available":false}`

	allGroupID       = "chacbco6lnnbn6cg5s91"
	secondAllGroupID = "chacbco6lnnbn6cg5sc0"
	adminsGroupID    = "chacbco6lnnbn6cg5sa3"
	serversGroupID   = "chacbco6lnnbn6cg5sa4"
	defaultPolicyID  = "chacbco6lnnbn6cg5sa0"

	adminsToServersPolicy = `{"id":"chacbco6lnnbn6cg5sa1","name":"mrsn-admin-to-servers","description":"","enabled":true,"source_posture_checks":[],` +
		`"rules":[{"id":"chacbco6lnnbn6cg5sa2","name":"ssh","description":"","enabled":true,"action":"accept","bidirectional":false,"protocol":"tcp","ports":["22"],` +
		`"sources":[{"id":"` + adminsGroupID + `","name":"mrsn-admins","peers_count":1}],"destinations":[{"id":"` + serversGroupID + `","name":"mrsn-servers","peers_count":4}]}]}`

	leftoverSetupKey = `{"allow_extra_dns_labels":false,"auto_groups":["` + allGroupID + `"],"ephemeral":false,"expires":"2026-12-05T08:00:00Z",` +
		`"id":"chacbco6lnnbn6cg5s98","key":"D0E12****","last_used":"0001-01-01T00:00:00Z","name":"mrsn-enroll-req-1c9e","revoked":false,` +
		`"state":"valid","type":"one-off","updated_at":"2026-12-04T09:00:00Z","usage_limit":1,"used_times":0,"valid":true}`
)

// groupsBody lists the All group, a second group named All (an IdP-issued duplicate) when
// asked for, and the two MRSN groups.
func groupsBody(withSecondAll bool) string {
	body := `[
  {"id":"` + allGroupID + `","name":"All","issued":"api","peers":[],"peers_count":2,"resources":null,"resources_count":0},` + "\n"
	if withSecondAll {
		body += `  {"id":"` + secondAllGroupID + `","name":"All","issued":"jwt","peers":[],"peers_count":0,"resources":null,"resources_count":0},` + "\n"
	}
	return body + `  {"id":"` + adminsGroupID + `","name":"mrsn-admins","issued":"api","peers":[],"peers_count":1,"resources":null,"resources_count":0},
  {"id":"` + serversGroupID + `","name":"mrsn-servers","issued":"api","peers":[],"peers_count":4,"resources":null,"resources_count":0}
]`
}

// policyBody is one policy with a single all-protocol rule from source to destination.
func policyBody(id, name string, enabled bool, ruleName string, ruleEnabled bool, source, destination string) string {
	return fmt.Sprintf(`{"id":%q,"name":%q,"description":"","enabled":%t,"source_posture_checks":null,"rules":[`+
		`{"id":%q,"name":%q,"description":"","enabled":%t,"action":"accept","bidirectional":true,"protocol":"all",`+
		`"sources":[{"id":%q,"name":"All","peers_count":2}],"destinations":[{"id":%q,"name":"All","peers_count":2}]}]}`,
		id, name, enabled, id, ruleName, ruleEnabled, source, destination)
}

// hardenedReplies is an instance that satisfies every check.
func hardenedReplies() map[string]replayReply {
	return map[string]replayReply{
		"GET /api/instance/version": {body: recordedVersion},
		"GET /api/groups":           {body: groupsBody(false)},
		"GET /api/policies":         {body: `[` + adminsToServersPolicy + `]`},
		"GET /api/setup-keys":       {body: `[]`},
	}
}

func checkNamed(t *testing.T, report HealthReport, name string) Check {
	t.Helper()
	for _, check := range report.Checks {
		if check.Name == name {
			return check
		}
	}
	t.Fatalf("report has no check %q: %+v", name, report.Checks)
	return Check{}
}

func TestCheckHealthPassesOnHardenedInstance(t *testing.T) {
	c, sentLog := newReplayClient(t, hardenedReplies())
	report := c.CheckHealth(context.Background())
	want := []Check{
		{Name: "pinned_server_version", Status: CheckPass, Detail: "management server runs the pinned version 0.84.1"},
		{Name: "no_default_policy", Status: CheckPass, Detail: "no policy is named Default (1 policies checked)"},
		{Name: "all_group_unreferenced", Status: CheckPass, Detail: "no policy rule references the All group"},
		{Name: "no_setup_keys", Status: CheckPass, Detail: "no setup keys exist"},
	}
	if !report.OK || !reflect.DeepEqual(report.Checks, want) {
		t.Errorf("ok=%v\n got %+v\nwant %+v", report.OK, report.Checks, want)
	}
	if report.PinnedVersion != PinnedVersion {
		t.Errorf("pinned version %q", report.PinnedVersion)
	}
	var paths []string
	for _, request := range sentLog() {
		if request.method != http.MethodGet || request.auth != "Token test-secret" || request.body != "" {
			t.Errorf("the doctor must only read: %+v", request)
		}
		paths = append(paths, request.path)
	}
	if want := []string{"/api/instance/version", "/api/groups", "/api/policies", "/api/setup-keys"}; !reflect.DeepEqual(paths, want) {
		t.Errorf("requested %v", paths)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "test-secret") {
		t.Errorf("report leaks the API token: %s", encoded)
	}
}

func TestCheckHealthComparesServerVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    CheckStatus
	}{
		{"0.84.1", CheckPass},
		{"v0.84.1", CheckPass},
		{"0.83.0", CheckFail},
		{"0.84.2", CheckFail},
		{"development", CheckFail},
		{"", CheckUnknown},
	} {
		t.Run(tc.version, func(t *testing.T) {
			replies := hardenedReplies()
			replies["GET /api/instance/version"] = replayReply{body: fmt.Sprintf(`{"management_current_version":%q}`, tc.version)}
			c, _ := newReplayClient(t, replies)
			report := c.CheckHealth(context.Background())
			check := checkNamed(t, report, "pinned_server_version")
			if check.Status != tc.want {
				t.Errorf("got %+v", check)
			}
			if report.OK != (tc.want == CheckPass) {
				t.Errorf("ok=%v for %+v", report.OK, check)
			}
		})
	}
}

func TestCheckHealthDetectsDefaultPolicyAndAllGroupReferences(t *testing.T) {
	for _, tc := range []struct {
		name                string
		policies            string
		withSecondAll       bool
		wantDefault         CheckStatus
		wantAllUnreferenced CheckStatus
		detailMustMention   string
	}{
		{
			name: "stock Default policy", policies: `[` + policyBody(defaultPolicyID, "Default", true, "Default", true, allGroupID, allGroupID) + `]`,
			wantDefault: CheckFail, wantAllUnreferenced: CheckFail, detailMustMention: defaultPolicyID,
		},
		{
			name: "Default policy switched off", policies: `[` + policyBody(defaultPolicyID, "Default", false, "Default", true, allGroupID, allGroupID) + `]`,
			wantDefault: CheckFail, wantAllUnreferenced: CheckFail, detailMustMention: "enabled=false",
		},
		{
			name: "Default rule switched off", policies: `[` + policyBody(defaultPolicyID, "Default", true, "Default", false, allGroupID, allGroupID) + `]`,
			wantDefault: CheckFail, wantAllUnreferenced: CheckFail,
		},
		{
			name: "renamed, still All to All", policies: `[` + policyBody("chacbco6lnnbn6cg5sd0", "legacy", true, "legacy", true, allGroupID, allGroupID) + `]`,
			wantDefault: CheckPass, wantAllUnreferenced: CheckFail, detailMustMention: "legacy",
		},
		{
			name: "All as source only", policies: `[` + policyBody("chacbco6lnnbn6cg5sd1", "admins-in", true, "r", true, allGroupID, adminsGroupID) + `]`,
			wantDefault: CheckPass, wantAllUnreferenced: CheckFail,
		},
		{
			name: "All as destination only", policies: `[` + policyBody("chacbco6lnnbn6cg5sd2", "servers-out", true, "r", true, serversGroupID, allGroupID) + `]`,
			wantDefault: CheckPass, wantAllUnreferenced: CheckFail,
		},
		{
			name: "second group named All", policies: `[` + policyBody("chacbco6lnnbn6cg5sd3", "dup", true, "r", true, secondAllGroupID, adminsGroupID) + `]`,
			withSecondAll: true, wantDefault: CheckPass, wantAllUnreferenced: CheckFail,
		},
		{
			name: "narrow policies only", policies: `[` + adminsToServersPolicy + `]`,
			wantDefault: CheckPass, wantAllUnreferenced: CheckPass,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := hardenedReplies()
			replies["GET /api/groups"] = replayReply{body: groupsBody(tc.withSecondAll)}
			replies["GET /api/policies"] = replayReply{body: tc.policies}
			c, _ := newReplayClient(t, replies)
			report := c.CheckHealth(context.Background())
			defaultCheck := checkNamed(t, report, "no_default_policy")
			if defaultCheck.Status != tc.wantDefault {
				t.Errorf("no_default_policy: got %+v", defaultCheck)
			}
			allCheck := checkNamed(t, report, "all_group_unreferenced")
			if allCheck.Status != tc.wantAllUnreferenced {
				t.Errorf("all_group_unreferenced: got %+v", allCheck)
			}
			if report.OK != (tc.wantDefault == CheckPass && tc.wantAllUnreferenced == CheckPass) {
				t.Errorf("ok=%v, checks %+v", report.OK, report.Checks)
			}
			for _, check := range []Check{defaultCheck, allCheck} {
				if tc.detailMustMention != "" && check.Status == CheckFail && !strings.Contains(check.Detail, tc.detailMustMention) {
					t.Errorf("detail should mention %q: %+v", tc.detailMustMention, check)
				}
			}
		})
	}
}

func TestCheckHealthDetectsSetupKeys(t *testing.T) {
	replies := hardenedReplies()
	replies["GET /api/setup-keys"] = replayReply{body: recordedSetupKeys}
	c, _ := newReplayClient(t, replies)
	report := c.CheckHealth(context.Background())
	check := checkNamed(t, report, "no_setup_keys")
	if check.Status != CheckFail || report.OK {
		t.Fatalf("got %+v ok=%v", check, report.OK)
	}
	for _, want := range []string{"2 setup keys", "chacbco6lnnbn6cg5s97", "Default key", "reusable", "valid", "chacbco6lnnbn6cg5s98", "overused"} {
		if !strings.Contains(check.Detail, want) {
			t.Errorf("detail should mention %q so the key can be found and removed: %s", want, check.Detail)
		}
	}
	// Masked or not, no key material belongs in a report.
	encoded, _ := json.Marshal(report)
	for _, secret := range []string{"C0D42", "D0E12", "A616097E"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("report contains key material %q: %s", secret, encoded)
		}
	}
}

func TestCheckHealthTruncatesLongFailureDetails(t *testing.T) {
	var keys []string
	for i := 0; i < 8; i++ {
		keys = append(keys, fmt.Sprintf(`{"id":"chacbco6lnnbn6cg5s%02d","key":"A6160****","name":"k%d","type":"one-off","expires":"0001-01-01T00:00:00Z","valid":true,"revoked":false,"state":"valid"}`, i, i))
	}
	replies := hardenedReplies()
	replies["GET /api/setup-keys"] = replayReply{body: `[` + strings.Join(keys, ",") + `]`}
	c, _ := newReplayClient(t, replies)
	check := checkNamed(t, c.CheckHealth(context.Background()), "no_setup_keys")
	if !strings.Contains(check.Detail, "8 setup keys") || !strings.Contains(check.Detail, "3 more") {
		t.Errorf("got %q", check.Detail)
	}
	if strings.Contains(check.Detail, "chacbco6lnnbn6cg5s05") {
		t.Errorf("only the first keys should be listed: %q", check.Detail)
	}
}

func TestCheckHealthReportsWhatItCannotVerify(t *testing.T) {
	for _, tc := range []struct {
		name        string
		endpoint    string
		status      int
		message     string
		wantUnknown []string
	}{
		{
			name: "server without the version endpoint", endpoint: "GET /api/instance/version",
			status: http.StatusNotFound, message: "not found", wantUnknown: []string{"pinned_server_version"},
		},
		{
			name: "non-admin token on policies", endpoint: "GET /api/policies",
			status: http.StatusForbidden, message: "no permissions", wantUnknown: []string{"no_default_policy", "all_group_unreferenced"},
		},
		{
			name: "non-admin token on groups", endpoint: "GET /api/groups",
			status: http.StatusForbidden, message: "no permissions", wantUnknown: []string{"all_group_unreferenced"},
		},
		{
			name: "server error on setup keys", endpoint: "GET /api/setup-keys",
			status: http.StatusInternalServerError, message: "internal server error", wantUnknown: []string{"no_setup_keys"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := hardenedReplies()
			replies[tc.endpoint] = replayReply{status: tc.status, body: fmt.Sprintf(`{"message":%q,"code":%d}`, tc.message, tc.status)}
			c, _ := newReplayClient(t, replies)
			report := c.CheckHealth(context.Background())
			for _, check := range report.Checks {
				want := CheckPass
				if slices.Contains(tc.wantUnknown, check.Name) {
					want = CheckUnknown
				}
				if check.Status != want {
					t.Errorf("%s: got %+v, want %s", check.Name, check, want)
				}
				if want == CheckUnknown && !strings.Contains(check.Detail, fmt.Sprintf("HTTP %d", tc.status)) {
					t.Errorf("%s: the detail should carry the cause: %s", check.Name, check.Detail)
				}
			}
			if report.OK {
				t.Errorf("an unverified property must keep the report from passing: %+v", report.Checks)
			}
		})
	}
}

func TestCheckHealthReportsMissingAllGroup(t *testing.T) {
	// NetBird does not allow the All group to be removed, so its absence means the wrong
	// account or token; it does not prove that nothing references the group.
	replies := hardenedReplies()
	replies["GET /api/groups"] = replayReply{body: `[]`}
	c, _ := newReplayClient(t, replies)
	report := c.CheckHealth(context.Background())
	if check := checkNamed(t, report, "all_group_unreferenced"); check.Status != CheckUnknown || report.OK {
		t.Errorf("got %+v ok=%v", check, report.OK)
	}
}

func TestHealthReportJSONShape(t *testing.T) {
	replies := hardenedReplies()
	replies["GET /api/policies"] = replayReply{status: http.StatusForbidden, body: `{"message":"no permissions","code":403}`}
	replies["GET /api/setup-keys"] = replayReply{body: `[` + leftoverSetupKey + `]`}
	c, _ := newReplayClient(t, replies)
	encoded, err := json.Marshal(c.CheckHealth(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		CheckedAt     time.Time `json:"checked_at"`
		BaseURL       string    `json:"base_url"`
		PinnedVersion string    `json:"pinned_version"`
		OK            bool      `json:"ok"`
		Checks        []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("%s: %v", encoded, err)
	}
	if decoded.OK || decoded.PinnedVersion != "0.84.1" || decoded.CheckedAt.IsZero() || !strings.HasPrefix(decoded.BaseURL, "https://127.0.0.1:") {
		t.Errorf("got %s", encoded)
	}
	statuses := map[string]string{}
	for _, check := range decoded.Checks {
		statuses[check.Name] = check.Status
		if check.Detail == "" {
			t.Errorf("check %s has no detail: %s", check.Name, encoded)
		}
	}
	want := map[string]string{
		"pinned_server_version": "pass", "no_default_policy": "unknown",
		"all_group_unreferenced": "unknown", "no_setup_keys": "fail",
	}
	if !reflect.DeepEqual(statuses, want) {
		t.Errorf("got %v", statuses)
	}
}
