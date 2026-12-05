package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wmqfl861/MRSN861/internal/policycheck"
	"github.com/wmqfl861/MRSN861/internal/substratedoctor"
)

const (
	examples    = "../../examples"
	regionsFile = "../../configs/regions.json"
)

var inventoryFlags = []string{"--inventory", filepath.Join(examples, "inventory.json"), "--regions", regionsFile}

const token = "nbp_SECRET_TOKEN_VALUE"

// cli runs mrsn in an environment without the API token.
func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return cliWithEnv(t, nil, args...)
}

func cliWithEnv(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, command{getenv: func(key string) string { return env[key] }, stdout: &stdout, stderr: &stderr})
	out, errs := stdout.String(), stderr.String()
	if strings.Contains(out, token) || strings.Contains(errs, token) {
		t.Errorf("output leaks the API token: stdout=%q stderr=%q", out, errs)
	}
	return code, out, errs
}

func TestHelpIsOnStdoutAndAUsageErrorOnStderr(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}} {
		if code, stdout, stderr := cli(t, args...); code != 0 || stdout != usage || stderr != "" {
			t.Errorf("%v: want exit 0 and the usage on stdout, got exit %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
	cases := map[string]struct {
		args []string
		want string
	}{
		"no command":                       {nil, "mrsn: a command is required\n"},
		"an unknown command":               {[]string{"polcy", "validate"}, `mrsn: unknown command "polcy"` + "\n"},
		"substrate without its subcommand": {[]string{"substrate"}, "mrsn: substrate requires doctor\n"},
		"substrate with another word":      {[]string{"substrate", "nurse"}, `mrsn: unknown substrate subcommand "nurse"` + "\n"},
		"enrollment with another word":     {[]string{"enrollment", "revoke"}, `mrsn: unknown enrollment subcommand "revoke"` + "\n"},
	}
	for name, tc := range cases {
		code, stdout, stderr := cli(t, tc.args...)
		if code != 2 || stdout != "" || stderr != tc.want+usage {
			t.Errorf("%s: want exit 2 and the reason before the usage, got exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
}

// Help is asked for the same way under every command, and answered the same way: the usage on
// stdout, exit 0, and no credential looked for. A subcommand a command does not have is refused
// with the help flag as without it.
func TestEveryCommandAnswersHelpOnStdout(t *testing.T) {
	asks := map[string]struct {
		args []string
		says string
	}{
		"policy":              {[]string{"policy", "-h"}, "usage: mrsn policy validate"},
		"policy validate":     {[]string{"policy", "validate", "--help"}, "usage: mrsn policy validate"},
		"policy evaluate":     {[]string{"policy", "evaluate", "-h"}, "usage: mrsn policy validate"},
		"inventory reconcile": {[]string{"inventory", "reconcile", "--help"}, "usage: mrsn inventory reconcile"},
		"enrollment list":     {[]string{"enrollment", "list", "--help"}, "usage: mrsn enrollment list"},
		"substrate doctor":    {[]string{"substrate", "doctor", "-h"}, "Usage:\n  mrsn substrate doctor -url"},
	}
	for name, tc := range asks {
		var stdout, stderr bytes.Buffer
		code := run(tc.args, command{getenv: func(string) string {
			t.Errorf("%s: help must not look for a credential", name)
			return ""
		}, stdout: &stdout, stderr: &stderr})
		if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), tc.says) {
			t.Errorf("%s: want the usage on stdout and exit 0, got exit %d, stdout %q, stderr %q", name, code, stdout.String(), stderr.String())
		}
	}
	refused := map[string][]string{
		"an unknown policy verb": {"policy", "check", "--help"},
		"inventory without one":  {"inventory", "--help"},
		"substrate without one":  {"substrate", "--help"},
	}
	for name, args := range refused {
		if code, stdout, stderr := cli(t, args...); code != 2 || stdout != "" || stderr == "" {
			t.Errorf("%s: want exit 2 and nothing on stdout, got exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
}

// `mrsn policy` is the command that is also kept as mrsn-policy-check. It answers the same, and
// a usage error inside it names `mrsn policy`.
func TestPolicyIsThePolicyCommand(t *testing.T) {
	policyPath := filepath.Join(examples, "policy.json")
	code, stdout, stderr := cli(t, append(append([]string{"policy", "validate"}, inventoryFlags...), policyPath)...)
	if code != 0 || stdout != "policy valid\n" || stderr != "" {
		t.Fatalf("policy validate: want exit 0 and a valid policy, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	files := []string{policyPath, filepath.Join(examples, "context.json"), filepath.Join(examples, "destination.json")}
	code, stdout, stderr = cli(t, append(append([]string{"policy", "evaluate"}, inventoryFlags...), files...)...)
	evaluateCode := code
	var oldStdout, oldStderr bytes.Buffer
	oldCode := policycheck.Run("mrsn-policy-check", append(append([]string{"eval"}, inventoryFlags...), files...), &oldStdout, &oldStderr)
	if evaluateCode != 0 || oldCode != 0 || stderr != "" || stdout == "" || stdout != oldStdout.String() {
		t.Errorf("policy evaluate must answer what mrsn-policy-check eval answers, and both must succeed:\nmrsn: exit %d, %q, %v\nold:  exit %d, %q, %v", evaluateCode, stdout, stderr, oldCode, oldStdout.String(), oldStderr.String())
	}
	code, stdout, stderr = cli(t, "policy")
	if code != 2 || stdout != "" || !strings.HasPrefix(stderr, "usage: mrsn policy validate ") || !strings.HasSuffix(stderr, "eval is the short spelling of evaluate. Flags come before the files. --inventory requires --regions: region codes come from the region registry.\n") {
		t.Errorf("policy without a subcommand: want the policy usage under the mrsn name, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// `mrsn substrate doctor` is the command that is also kept as mrsn-substrate-doctor. Its
// messages name `mrsn substrate doctor`, and it reads the token from the environment only.
func TestSubstrateDoctorIsTheDoctorCommand(t *testing.T) {
	code, stdout, stderr := cli(t, "substrate", "doctor", "-url", "https://netbird.example.test")
	if code != 2 || stdout != "" || stderr != "mrsn substrate doctor: "+substratedoctor.TokenEnv+" is not set\n" {
		t.Fatalf("without a token: want exit 2 and the doctor's message, got exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	// With a token and a server that is gone, the command runs on its real path, with the
	// system roots: it reports that nothing could be verified and exits 1.
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	code, stdout, stderr = cliWithEnv(t, map[string]string{substratedoctor.TokenEnv: token}, "substrate", "doctor", "-url", url)
	var report struct {
		OK     bool `json:"ok"`
		Checks []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"checks"`
	}
	if err := json.NewDecoder(strings.NewReader(stdout)).Decode(&report); code != 1 || err != nil || report.OK || len(report.Checks) != 4 || stderr != "" {
		t.Fatalf("a server that is gone: want exit 1 and a report of four unverified checks, got exit %d, stdout %q, stderr %q, %v", code, stdout, stderr, err)
	}
	for _, check := range report.Checks {
		if check.Status != "unknown" {
			t.Errorf("%s: got %q, want unknown", check.Name, check.Status)
		}
	}
}
