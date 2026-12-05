package substratedoctor

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	token           = "nbp_SECRET_TOKEN_VALUE"
	fakePlainKey    = "setup-key-SENTINEL"
	secretErrorBody = `{"message":"Token ` + token + ` / ` + fakePlainKey + `","code":403}`
)

// The bodies follow NetBird v0.84.1 (tag v0.84.1, commit c3cbccc).
const (
	versionBody = `{"management_current_version":"0.84.1","dashboard_available_version":"2.15.0","management_available_version":"0.84.1","management_update_available":false}`
	groupsBody  = `[
  {"id": "chacbco6lnnbn6cg5s91", "name": "All", "issued": "api", "peers": [], "peers_count": 2, "resources": null, "resources_count": 0},
  {"id": "chacbco6lnnbn6cg5sa3", "name": "mrsn-admins", "issued": "api", "peers": [], "peers_count": 1, "resources": null, "resources_count": 0},
  {"id": "chacbco6lnnbn6cg5sa4", "name": "mrsn-servers", "issued": "api", "peers": [], "peers_count": 4, "resources": null, "resources_count": 0}
]`
	narrowPolicyBody = `[{
  "id": "chacbco6lnnbn6cg5sa1", "name": "mrsn-admin-ssh", "description": "", "enabled": true, "source_posture_checks": null,
  "rules": [{
    "id": "chacbco6lnnbn6cg5sa2", "name": "ssh", "description": "", "enabled": true, "action": "accept",
    "bidirectional": false, "protocol": "tcp", "ports": ["22"],
    "sources": [{"id": "chacbco6lnnbn6cg5sa3", "name": "mrsn-admins", "peers_count": 1}],
    "destinations": [{"id": "chacbco6lnnbn6cg5sa4", "name": "mrsn-servers", "peers_count": 4}]
  }]
}]`
	defaultPolicyBody = `[{
  "id": "chacbco6lnnbn6cg5sa0", "name": "Default",
  "description": "This is a default rule that allows connections between all the resources",
  "enabled": true, "source_posture_checks": null,
  "rules": [{
    "id": "chacbco6lnnbn6cg5sa0", "name": "Default",
    "description": "This is a default rule that allows connections between all the resources",
    "enabled": true, "action": "accept", "bidirectional": true, "protocol": "all",
    "sources": [{"id": "chacbco6lnnbn6cg5s91", "name": "All", "peers_count": 2}],
    "destinations": [{"id": "chacbco6lnnbn6cg5s91", "name": "All", "peers_count": 2}]
  }]
}]`
	leftoverKeyBody = `[{
  "allow_extra_dns_labels": false, "auto_groups": ["chacbco6lnnbn6cg5s91"], "ephemeral": false,
  "expires": "2026-12-05T08:00:00Z", "id": "chacbco6lnnbn6cg5s98", "key": "D0E12****",
  "last_used": "0001-01-01T00:00:00Z", "name": "mrsn-enroll-req-1c9e", "revoked": false, "state": "valid",
  "type": "one-off", "updated_at": "2026-12-04T09:00:00Z", "usage_limit": 1, "used_times": 0, "valid": true
}]`
	forbiddenBody = `{"message":"no permissions","code":403}`
	notFoundBody  = `{"message":"not found","code":404}`
)

// startNetBird answers the endpoints the doctor reads with the given bodies; a missing
// endpoint answers 404. When the test ends every request must have been an authenticated GET.
func startNetBird(t *testing.T, replies map[string]string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var requests []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.RequestURI()+" | "+r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		body, ok := replies[r.Method+" "+r.URL.Path]
		switch {
		case !ok:
			w.WriteHeader(http.StatusNotFound)
			body = notFoundBody
		case body == forbiddenBody || body == secretErrorBody:
			w.WriteHeader(http.StatusForbidden)
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, request := range requests {
			if !strings.HasPrefix(request, "GET /api/") || !strings.HasSuffix(request, " | Token "+token) {
				t.Errorf("the doctor sent %q", request)
			}
		}
	})
	return srv
}

// hardenedReplies is an instance that satisfies every check.
func hardenedReplies() map[string]string {
	return map[string]string{
		"GET /api/instance/version": versionBody,
		"GET /api/groups":           groupsBody,
		"GET /api/policies":         narrowPolicyBody,
		"GET /api/setup-keys":       `[]`,
	}
}

type outcome struct {
	code   int
	stdout string
	stderr string
}

// runDoctor runs the command against the server with the given environment, which is the
// only place the token is ever read from.
func runDoctor(t *testing.T, srv *httptest.Server, args []string, env map[string]string) outcome {
	t.Helper()
	var stdout, stderr bytes.Buffer
	client := (*http.Client)(nil)
	if srv != nil {
		client = srv.Client()
	}
	code := Run(args, Command{Getenv: func(key string) string { return env[key] }, Client: client, Stdout: &stdout, Stderr: &stderr})
	out := outcome{code: code, stdout: stdout.String(), stderr: stderr.String()}
	if strings.Contains(out.stdout, token) || strings.Contains(out.stderr, token) {
		t.Errorf("output leaks the API token: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
	return out
}

// runDoctorAs is runDoctor for a command that was called under the given name.
func runDoctorAs(t *testing.T, name string, srv *httptest.Server, args []string, env map[string]string) outcome {
	t.Helper()
	var stdout, stderr bytes.Buffer
	client := (*http.Client)(nil)
	if srv != nil {
		client = srv.Client()
	}
	code := Run(args, Command{Name: name, Getenv: func(key string) string { return env[key] }, Client: client, Stdout: &stdout, Stderr: &stderr})
	out := outcome{code: code, stdout: stdout.String(), stderr: stderr.String()}
	if strings.Contains(out.stdout, token) || strings.Contains(out.stderr, token) {
		t.Errorf("output leaks the API token: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
	return out
}

// The command is reached under two names: as mrsn-substrate-doctor, and as `mrsn substrate
// doctor`. Its messages and its usage name the one it was called as.
func TestTheDoctorNamesItselfAfterItsCaller(t *testing.T) {
	srv := startNetBird(t, hardenedReplies())
	for name, want := range map[string]string{"": "mrsn-substrate-doctor", "mrsn substrate doctor": "mrsn substrate doctor"} {
		out := runDoctorAs(t, name, srv, []string{"-url", srv.URL}, nil)
		// A missing token prints its message and no usage, as it always has.
		if out.code != exitUsage || out.stdout != "" || out.stderr != want+": "+TokenEnv+" is not set\n" {
			t.Errorf("%q, missing token: want the message under %q, got exit %d, stdout %q, stderr %q", name, want, out.code, out.stdout, out.stderr)
		}
		if out = runDoctorAs(t, name, srv, []string{"-url", srv.URL, "extra"}, withToken()); out.code != exitUsage || !strings.Contains(out.stderr, "Usage:\n  "+want+" -url <") {
			t.Errorf("%q, unexpected argument: want the usage under %q, got exit %d, stderr %q", name, want, out.code, out.stderr)
		}
		if out = runDoctorAs(t, name, srv, []string{"--bogus"}, withToken()); out.code != exitUsage || !strings.Contains(out.stderr, want+": invalid arguments\n") {
			t.Errorf("%q, invalid arguments: want the message under %q, got exit %d, stderr %q", name, want, out.code, out.stderr)
		}
	}
}

func withToken() map[string]string { return map[string]string{TokenEnv: token} }

type reportJSON struct {
	OK     bool `json:"ok"`
	Checks []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	} `json:"checks"`
}

func decodeReport(t *testing.T, out outcome) reportJSON {
	t.Helper()
	var report reportJSON
	if err := json.NewDecoder(strings.NewReader(out.stdout)).Decode(&report); err != nil {
		t.Fatalf("stdout is not a JSON report: %q (%v)", out.stdout, err)
	}
	if len(report.Checks) != 4 {
		t.Fatalf("expected four checks, got %+v", report.Checks)
	}
	for _, check := range report.Checks {
		if check.Detail == "" {
			t.Errorf("check %s has no detail", check.Name)
		}
	}
	return report
}

func TestDoctorPassesOnHardenedInstance(t *testing.T) {
	srv := startNetBird(t, hardenedReplies())
	out := runDoctor(t, srv, []string{"-url", srv.URL}, withToken())
	if out.code != exitPass {
		t.Fatalf("exit code %d: %s", out.code, out.stderr)
	}
	if report := decodeReport(t, out); !report.OK {
		t.Errorf("report says not ok: %+v", report.Checks)
	}
	if out.stderr != "" {
		t.Errorf("unexpected stderr: %q", out.stderr)
	}
	if !strings.HasPrefix(out.stdout, "{\n  \"checked_at\": ") || !strings.Contains(out.stdout, "\"pinned_version\": \"0.84.1\"") {
		t.Errorf("report is not indented JSON with the pinned version: %q", out.stdout)
	}
}

func TestDoctorExitsNonZeroWhenACheckDoesNotPass(t *testing.T) {
	for _, tc := range []struct {
		name       string
		endpoint   string
		body       string
		wantStatus map[string]string
	}{
		{
			name: "Default policy exists", endpoint: "GET /api/policies", body: defaultPolicyBody,
			wantStatus: map[string]string{"no_default_policy": "fail", "all_group_unreferenced": "fail"},
		},
		{
			name: "leftover setup key", endpoint: "GET /api/setup-keys", body: leftoverKeyBody,
			wantStatus: map[string]string{"no_setup_keys": "fail"},
		},
		{
			name: "non-admin token", endpoint: "GET /api/policies", body: forbiddenBody,
			wantStatus: map[string]string{"no_default_policy": "unknown", "all_group_unreferenced": "unknown"},
		},
		{
			name: "server without the version endpoint", endpoint: "GET /api/instance/version",
			wantStatus: map[string]string{"pinned_server_version": "unknown"},
		},
		{
			name: "policy group missing from inventory", endpoint: "GET /api/policies",
			body:       strings.Replace(narrowPolicyBody, "chacbco6lnnbn6cg5sa4", "missing-fixture-group", 1),
			wantStatus: map[string]string{"all_group_unreferenced": "unknown"},
		},
		{
			name: "null setup key inventory", endpoint: "GET /api/setup-keys", body: `null`,
			wantStatus: map[string]string{"no_setup_keys": "unknown"},
		},
		{
			name: "error with secret sentinels", endpoint: "GET /api/policies", body: secretErrorBody,
			wantStatus: map[string]string{"no_default_policy": "unknown", "all_group_unreferenced": "unknown"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := hardenedReplies()
			if tc.body == "" {
				delete(replies, tc.endpoint)
			} else {
				replies[tc.endpoint] = tc.body
			}
			srv := startNetBird(t, replies)
			out := runDoctor(t, srv, []string{"-url", srv.URL}, withToken())
			if out.code != exitNotPassed {
				t.Fatalf("exit code %d, want %d: %s", out.code, exitNotPassed, out.stdout)
			}
			report := decodeReport(t, out)
			if report.OK {
				t.Errorf("report says ok: %+v", report.Checks)
			}
			for _, check := range report.Checks {
				want, affected := tc.wantStatus[check.Name]
				if !affected {
					want = "pass"
				}
				if check.Status != want {
					t.Errorf("%s: got %q, want %q (%s)", check.Name, check.Status, want, check.Detail)
				}
			}
			if strings.Contains(out.stdout, "D0E12") || strings.Contains(out.stdout, fakePlainKey) || strings.Contains(out.stderr, fakePlainKey) {
				t.Errorf("output contains key material: stdout=%q stderr=%q", out.stdout, out.stderr)
			}
		})
	}
}

func TestDoctorReportsOnlyTheOrigin(t *testing.T) {
	const path = "/location-sentinel"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, path+"/api/") {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		body, ok := hardenedReplies()["GET "+strings.TrimPrefix(r.URL.Path, path)]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	out := runDoctor(t, srv, []string{"-url", srv.URL + path}, withToken())
	if out.code != exitPass || !strings.Contains(out.stdout, srv.URL) || strings.Contains(out.stdout, path) {
		t.Fatalf("want a successful report with only the origin: %+v", out)
	}
}

func TestDoctorExitsNonZeroWhenServerIsUnreachable(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	out := runDoctor(t, nil, []string{"-url", url}, withToken())
	if out.code != exitNotPassed {
		t.Fatalf("exit code %d: %s", out.code, out.stdout)
	}
	for _, check := range decodeReport(t, out).Checks {
		if check.Status != "unknown" {
			t.Errorf("%s: got %q, want unknown", check.Name, check.Status)
		}
	}
}

func TestDoctorUsageErrors(t *testing.T) {
	srv := startNetBird(t, hardenedReplies())
	for _, tc := range []struct {
		name      string
		args      []string
		env       map[string]string
		stderrHas string
	}{
		{name: "no arguments", env: withToken(), stderrHas: "-url"},
		{name: "missing token", args: []string{"-url", srv.URL}, stderrHas: TokenEnv},
		{name: "blank token", args: []string{"-url", srv.URL}, env: map[string]string{TokenEnv: "  "}, stderrHas: TokenEnv},
		{name: "plain HTTP URL", args: []string{"-url", "http://netbird.example.test"}, env: withToken(), stderrHas: "HTTPS"},
		{name: "URL with credentials", args: []string{"-url", "https://user:pass@netbird.example.test"}, env: withToken(), stderrHas: "userinfo"},
		{name: "token as a flag", args: []string{"-url", srv.URL, "-token", token}, env: withToken(), stderrHas: "invalid arguments"},
		{name: "malformed flag with credential text", args: []string{"---" + token}, env: withToken(), stderrHas: "invalid arguments"},
		{name: "unexpected argument", args: []string{"-url", srv.URL, "extra"}, env: withToken(), stderrHas: "Usage:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := runDoctor(t, srv, tc.args, tc.env)
			if out.code != exitUsage {
				t.Errorf("exit code %d, want %d", out.code, exitUsage)
			}
			if out.stdout != "" {
				t.Errorf("a usage error must not print a report: %q", out.stdout)
			}
			if !strings.Contains(out.stderr, tc.stderrHas) {
				t.Errorf("stderr %q does not mention %q", out.stderr, tc.stderrHas)
			}
			if strings.Contains(out.stderr, "user:pass") {
				t.Errorf("stderr echoes credentials: %q", out.stderr)
			}
		})
	}
}

// Asking for help is not a usage error: the usage is on stdout, the exit status is 0, and the
// token is not looked for. So it is under either name the command has, wherever the help stands
// among the arguments.
func TestDoctorHelpIsOnStdout(t *testing.T) {
	for name, want := range map[string]string{"": "mrsn-substrate-doctor", "mrsn substrate doctor": "mrsn substrate doctor"} {
		for _, args := range [][]string{{"-h"}, {"--help"}, {"help"}, {"-url", "https://netbird.example.test", "-h"}} {
			var lookups int
			var stdout, stderr bytes.Buffer
			code := Run(args, Command{Name: name, Getenv: func(string) string { lookups++; return "" }, Stdout: &stdout, Stderr: &stderr})
			if code != exitPass || lookups != 0 || stdout.String() != usageFor(want) || stderr.Len() != 0 {
				t.Errorf("%q, %v: want the usage on stdout, exit 0 and no lookup of the token, got exit %d, %d lookups, stdout %q, stderr %q", name, args, code, lookups, stdout.String(), stderr.String())
			}
		}
	}
}
