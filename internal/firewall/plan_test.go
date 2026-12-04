package firewall

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)

func verified(at time.Time) Verification {
	return Verification{VerifiedAt: at, Operator: "ops-alice", Evidence: "INC-1234/overlay-check.log"}
}

// A host with no host firewall and no public rule inventory: the Linux plan needs neither.
func host() Host {
	return Host{
		ID:                          "cn-01",
		Platform:                    LinuxNFT,
		OverlayInterface:            "wt0",
		OverlayCIDRs:                []string{"100.96.0.0/16", "fd00:1234::/64"},
		ManagementPorts:             []PortProtocol{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 3389}},
		OverlayConnectivityVerified: verified(now.Add(-2 * time.Hour)),
		ConsoleRecoveryVerified:     verified(now.Add(-3 * time.Hour)),
	}
}

func windowsHost() Host {
	h := host()
	h.Platform = WindowsFirewall
	h.ExistingPublicManagementRuleIDs = []string{"public-rdp", " public-ssh "}
	return h
}

func mustPlan(t *testing.T, h Host) Plan {
	t.Helper()
	p, err := BuildMigrationPlan(h, Options{Now: now})
	if err != nil {
		t.Fatalf("plan for %s: %v", h.Platform, err)
	}
	return p
}

func bothPlatforms() []Host {
	return []Host{host(), windowsHost()}
}

func TestPlanIsReviewOnlyAndNeverEnabled(t *testing.T) {
	for _, h := range bothPlatforms() {
		p := mustPlan(t, h)
		if p.ApplyEnabled || !p.RequiresManualApproval || p.Stage != "STAGED_MIGRATION_PLAN_ONLY" {
			t.Fatalf("%s: %+v", h.Platform, p)
		}
		if p.RollbackAfter.Duration() != 5*time.Minute {
			t.Fatalf("default rollback window: %s", p.RollbackAfter.Duration())
		}
		if p.HostID != "cn-01" || p.Platform != h.Platform || p.OverlayInterface != "wt0" {
			t.Fatalf("plan header does not echo the host: %+v", p)
		}
	}
}

func TestRefuseUnknownPlatformAndMissingIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Host)
		want   string
	}{
		{"unsupported platform", func(h *Host) { h.Platform = "UBUNTU_IPTABLES" }, "unsupported platform"},
		{"missing host ID", func(h *Host) { h.ID = " " }, "host ID"},
		{"missing overlay interface", func(h *Host) { h.OverlayInterface = "" }, "overlay interface"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, h := range bothPlatforms() {
				tc.change(&h)
				if _, err := BuildMigrationPlan(h, Options{Now: now}); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("%s: got %v, want error mentioning %q", h.Platform, err, tc.want)
				}
			}
		})
	}
}

func TestRefuseWithoutVerifiedOverlayConnectivity(t *testing.T) {
	for _, h := range bothPlatforms() {
		h.OverlayConnectivityVerified = Verification{}
		_, err := BuildMigrationPlan(h, Options{Now: now})
		if err == nil || !strings.Contains(err.Error(), "overlay connectivity") {
			t.Fatalf("%s: got %v", h.Platform, err)
		}
	}
}

func TestRefuseWithoutVerifiedConsoleRecovery(t *testing.T) {
	for _, h := range bothPlatforms() {
		h.ConsoleRecoveryVerified = Verification{}
		_, err := BuildMigrationPlan(h, Options{Now: now})
		if err == nil || !strings.Contains(err.Error(), "console recovery") {
			t.Fatalf("%s: got %v", h.Platform, err)
		}
	}
}

func TestVerificationIsValidFor24HoursRelativeToNow(t *testing.T) {
	for _, tc := range []struct {
		name  string
		at    time.Time
		valid bool
	}{
		{"a minute ago", now.Add(-time.Minute), true},
		{"exactly 24 hours ago", now.Add(-VerificationMaxAge), true},
		{"older than 24 hours", now.Add(-VerificationMaxAge - time.Second), false},
		{"dated in the future", now.Add(time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, check := range []string{"overlay", "console"} {
				h := host()
				if check == "overlay" {
					h.OverlayConnectivityVerified = verified(tc.at)
				} else {
					h.ConsoleRecoveryVerified = verified(tc.at)
				}
				_, err := BuildMigrationPlan(h, Options{Now: now})
				if tc.valid && err != nil {
					t.Fatalf("%s: %v", check, err)
				}
				if !tc.valid && (err == nil || !strings.Contains(err.Error(), check)) {
					t.Fatalf("%s: got %v", check, err)
				}
			}
		})
	}
}

func TestVerificationWindowIsRelativeToTheNowOption(t *testing.T) {
	h := host()
	at := now.Add(-48 * time.Hour)
	h.OverlayConnectivityVerified, h.ConsoleRecoveryVerified = verified(at), verified(at)
	if _, err := BuildMigrationPlan(h, Options{Now: now}); err == nil {
		t.Fatal("48-hour-old verification accepted")
	}
	if _, err := BuildMigrationPlan(h, Options{Now: at.Add(time.Hour)}); err != nil {
		t.Fatalf("verification rejected one hour after it was made: %v", err)
	}
}

func TestPlanRequiresAnExplicitNow(t *testing.T) {
	for _, h := range bothPlatforms() {
		if _, err := BuildMigrationPlan(h, Options{}); err == nil || !strings.Contains(err.Error(), "Now") {
			t.Fatalf("%s: a plan was built without Now (err=%v)", h.Platform, err)
		}
	}
}

func TestPlanRecordsEvaluatedAt(t *testing.T) {
	for _, h := range bothPlatforms() {
		if p := mustPlan(t, h); !p.EvaluatedAt.Equal(now) {
			t.Fatalf("%s: evaluated_at is %s, want the Now the window was judged against (%s)", h.Platform, p.EvaluatedAt, now)
		}
	}
	b, err := json.Marshal(mustPlan(t, host()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"evaluated_at":"2026-12-03T09:00:00Z"`) {
		t.Fatalf("evaluated_at is not serialized as RFC 3339: %s", b)
	}
	var back Plan
	if err := json.Unmarshal(b, &back); err != nil || !back.EvaluatedAt.Equal(now) {
		t.Fatalf("evaluated_at does not decode as RFC 3339: %+v %v", back.EvaluatedAt, err)
	}
	// The window is judged against Now alone, whatever the system clock says.
	at := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	h := host()
	h.OverlayConnectivityVerified, h.ConsoleRecoveryVerified = verified(at.Add(-time.Hour)), verified(at.Add(-time.Hour))
	if p, err := BuildMigrationPlan(h, Options{Now: at}); err != nil || !p.EvaluatedAt.Equal(at) {
		t.Fatalf("plan judged against a 2020 Now: err=%v evaluated_at=%s", err, p.EvaluatedAt)
	}
}

func TestVerificationNeedsOperatorAndEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Verification)
		want   string
	}{
		{"no operator", func(v *Verification) { v.Operator = "  " }, "operator"},
		{"no evidence reference", func(v *Verification) { v.Evidence = "" }, "evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, check := range []string{"overlay", "console"} {
				h := host()
				if check == "overlay" {
					tc.change(&h.OverlayConnectivityVerified)
				} else {
					tc.change(&h.ConsoleRecoveryVerified)
				}
				_, err := BuildMigrationPlan(h, Options{Now: now})
				if err == nil || !strings.Contains(err.Error(), check) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("%s: got %v", check, err)
				}
			}
		})
	}
}

func TestPlanRecordsTheVerifications(t *testing.T) {
	h := host()
	p := mustPlan(t, h)
	if p.Verified.OverlayConnectivity != h.OverlayConnectivityVerified || p.Verified.ConsoleRecovery != h.ConsoleRecoveryVerified {
		t.Fatalf("%+v", p.Verified)
	}
}

func TestRequireBothAddressFamilies(t *testing.T) {
	for _, cidrs := range [][]string{nil, {"100.96.0.0/16"}, {"fd00:1234::/64"}} {
		for _, h := range bothPlatforms() {
			h.OverlayCIDRs = cidrs
			_, err := BuildMigrationPlan(h, Options{Now: now})
			if err == nil || !strings.Contains(err.Error(), "IPv4") || !strings.Contains(err.Error(), "IPv6") {
				t.Fatalf("%s with %v: got %v", h.Platform, cidrs, err)
			}
		}
	}
}

func TestRejectInvalidOverlayCIDRs(t *testing.T) {
	for _, tc := range []struct {
		cidrs []string
		want  string
	}{
		{[]string{"bad", "fd00:1234::/64"}, "invalid overlay CIDR"},
		{[]string{"100.96.0.0/16", "::ffff:100.97.0.0/112"}, "IPv4-mapped"},
	} {
		h := host()
		h.OverlayCIDRs = tc.cidrs
		if _, err := BuildMigrationPlan(h, Options{Now: now}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%v: got %v, want error mentioning %q", tc.cidrs, err, tc.want)
		}
	}
}

func TestRejectInvalidManagementPorts(t *testing.T) {
	for _, ports := range [][]PortProtocol{
		nil,
		{},
		{{Protocol: "tcp", Port: 0}},
		{{Protocol: "icmp", Port: 22}},
		{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 22}},
	} {
		for _, h := range bothPlatforms() {
			h.ManagementPorts = ports
			if _, err := BuildMigrationPlan(h, Options{Now: now}); err == nil {
				t.Fatalf("%s with %v: ports accepted", h.Platform, ports)
			}
		}
	}
}

func TestRollbackWindowBounds(t *testing.T) {
	for _, tc := range []struct {
		window time.Duration
		valid  bool
	}{
		{2*time.Minute - time.Second, false},
		{2 * time.Minute, true},
		{10 * time.Minute, true},
		{30 * time.Minute, true},
		{30*time.Minute + time.Second, false},
		{-time.Minute, false},
		{2*time.Minute + 500*time.Millisecond, false},
	} {
		for _, h := range bothPlatforms() {
			p, err := BuildMigrationPlan(h, Options{RollbackAfter: tc.window, Now: now})
			if !tc.valid {
				if err == nil {
					t.Fatalf("%s: rollback window %s accepted", h.Platform, tc.window)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s: rollback window %s rejected: %v", h.Platform, tc.window, err)
			}
			if p.RollbackAfter.Duration() != tc.window {
				t.Fatalf("rollback window: got %s, want %s", p.RollbackAfter.Duration(), tc.window)
			}
		}
	}
}

func TestRollbackWindowSerializesAsDurationString(t *testing.T) {
	b, err := json.Marshal(mustPlan(t, host()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"rollback_after":"5m0s"`) || strings.Contains(string(b), "e+") {
		t.Fatalf("rollback_after is not a duration string: %s", b)
	}
	var back Plan
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.RollbackAfter.Duration() != 5*time.Minute {
		t.Fatalf("round trip: %s", back.RollbackAfter.Duration())
	}
	for _, bad := range []string{`300000000000`, `300`, `"5"`, `"five minutes"`} {
		if json.Unmarshal([]byte(bad), new(RollbackWindow)) == nil {
			t.Errorf("rollback window %s decoded", bad)
		}
	}
}

func TestLinuxPlanWarnsWhenExistingRuleIDsAreSupplied(t *testing.T) {
	h := host()
	h.ExistingPublicManagementRuleIDs = []string{" public-rdp ", "", "public-ssh"}
	p := mustPlan(t, h)
	var hits []string
	for _, w := range p.Warnings {
		if strings.Contains(w, "not used on Linux") {
			hits = append(hits, w)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("want exactly one warning saying the rule IDs are not used on Linux, got %q", p.Warnings)
	}
	for _, want := range []string{"existing_public_management_rule_ids", "public-rdp, public-ssh", "disables"} {
		if !strings.Contains(hits[0], want) {
			t.Errorf("warning lacks %q: %q", want, hits[0])
		}
	}
	for _, ids := range [][]string{nil, {}, {""}, {"  "}} {
		h.ExistingPublicManagementRuleIDs = ids
		if warningsContain(mustPlan(t, h).Warnings, "not used on Linux") {
			t.Fatalf("%v: warned although no rule ID was supplied", ids)
		}
	}
	if warningsContain(mustPlan(t, windowsHost()).Warnings, "not used on Linux") {
		t.Fatal("Windows plan carries the Linux-only warning")
	}
}

func TestWindowsPlanScopesEveryAllowRule(t *testing.T) {
	h := windowsHost()
	p := mustPlan(t, h)
	if p.Linux != nil || p.Windows == nil || p.Windows.RuleGroup != "MRSN Managed Rules" {
		t.Fatalf("%+v", p)
	}
	if len(p.Windows.AllowRules) != len(h.ManagementPorts) {
		t.Fatalf("expected one allow rule per management port, got %+v", p.Windows.AllowRules)
	}
	for i, r := range p.Windows.AllowRules {
		if r.Direction != "IN" || r.Action != "ALLOW" || r.Interface != "wt0" {
			t.Errorf("rule %d is not an inbound allow rule on the overlay interface: %+v", i, r)
		}
		if r.Protocol == "" || r.Port == 0 || r.Protocol != p.ManagementPorts[i].Protocol || r.Port != p.ManagementPorts[i].Port {
			t.Errorf("rule %d is not scoped to one protocol and port: %+v", i, r)
		}
		if !slices.Equal(r.SourceCIDRs, []string{"100.96.0.0/16", "fd00:1234::/64"}) {
			t.Errorf("rule %d is not scoped to the overlay CIDRs of both families: %+v", i, r)
		}
		if r.Name != fmt.Sprintf("management-%s-%d-overlay", r.Protocol, r.Port) || r.Comment == "" {
			t.Errorf("rule %d lacks a stable name or comment: %+v", i, r)
		}
	}
}

func TestWindowsPlanDisablesExactlyTheInventoriedRules(t *testing.T) {
	p := mustPlan(t, windowsHost())
	if !slices.Equal(p.Windows.DisableRuleIDs, []string{"public-rdp", "public-ssh"}) {
		t.Fatalf("rule IDs not trimmed and sorted: %v", p.Windows.DisableRuleIDs)
	}
	var kinds []string
	for _, s := range p.Windows.Steps {
		kinds = append(kinds, s.Kind+" "+s.Target)
	}
	if !slices.Equal(kinds, []string{"ADD_RULES MRSN Managed Rules", "DISABLE_RULE public-rdp", "DISABLE_RULE public-ssh"}) {
		t.Fatalf("steps: %v", kinds)
	}
	// Rollback restores the public path first, then removes what MRSN added.
	kinds = nil
	for _, s := range p.Windows.Rollback {
		kinds = append(kinds, s.Kind+" "+s.Target)
	}
	if !slices.Equal(kinds, []string{"RE_ENABLE_RULE public-rdp", "RE_ENABLE_RULE public-ssh", "REMOVE_RULES MRSN Managed Rules"}) {
		t.Fatalf("rollback: %v", kinds)
	}
}

func TestWindowsPlanRequiresExactInventoriedRuleIDs(t *testing.T) {
	for _, ids := range [][]string{nil, {}, {""}, {" ", "public-ssh"}, {"same", "same"}} {
		h := windowsHost()
		h.ExistingPublicManagementRuleIDs = ids
		_, err := BuildMigrationPlan(h, Options{Now: now})
		if err == nil || !strings.Contains(err.Error(), "rule ID") {
			t.Fatalf("%v: got %v", ids, err)
		}
	}
}

func TestPlanCarriesOnlyItsOwnPlatformSection(t *testing.T) {
	for _, tc := range []struct {
		host            Host
		present, absent string
	}{
		{host(), "linux", "windows"},
		{windowsHost(), "windows", "linux"},
	} {
		b, err := json.Marshal(mustPlan(t, tc.host))
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(b, &raw); err != nil {
			t.Fatal(err)
		}
		if string(raw[tc.absent]) != "null" || string(raw[tc.present]) == "null" {
			t.Fatalf("%s plan: %s=%s %s=%s", tc.host.Platform, tc.present, raw[tc.present], tc.absent, raw[tc.absent])
		}
		if string(raw["apply_enabled"]) != "false" || string(raw["requires_manual_approval"]) != "true" {
			t.Fatalf("safety flags: apply_enabled=%s requires_manual_approval=%s", raw["apply_enabled"], raw["requires_manual_approval"])
		}
	}
}
