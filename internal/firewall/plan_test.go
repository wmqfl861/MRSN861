package firewall

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)

func verified(at time.Time) Verification {
	return Verification{VerifiedAt: at, Operator: "ops-alice", Evidence: "INC-1234/overlay-check.log"}
}

// Linux needs the dedicated table's observed absence, not a public rule inventory.
func host() Host {
	return Host{
		ID:                          "cn-01",
		Platform:                    LinuxNFT,
		OverlayInterface:            "wt0",
		OverlayCIDRs:                []string{"100.96.0.0/16", "fd00:1234::/64"},
		ManagementPorts:             []PortProtocol{{Protocol: "tcp", Port: 22, Path: PathInput}, {Protocol: "tcp", Port: 3389, Path: PathInput}},
		ManagedObject:               ManagedObjectObservation{Target: LinuxTable, State: ManagedObjectAbsent, Verification: verified(now.Add(-time.Hour))},
		OverlayConnectivityVerified: verified(now.Add(-2 * time.Hour)),
		ConsoleRecoveryVerified:     verified(now.Add(-3 * time.Hour)),
	}
}

func windowsHost() Host {
	h := host()
	h.Platform = WindowsFirewall
	h.ManagedObject.Target = WindowsRuleGroup
	h.ExistingPublicManagementRules = []PublicManagementRule{
		{Name: "public-ssh", Enabled: new(true)},
		{Name: "public-rdp", Enabled: new(false)},
	}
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
	h.ManagedObject.Verification = verified(at)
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
	h.ManagedObject.Verification = verified(at.Add(-time.Hour))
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
		{{Protocol: "tcp", Port: 0, Path: PathInput}},
		{{Protocol: "icmp", Port: 22, Path: PathInput}},
		{{Protocol: "TCP", Port: 22, Path: PathInput}, {Protocol: "tcp", Port: 22, Path: PathInput}},
	} {
		for _, h := range bothPlatforms() {
			h.ManagementPorts = ports
			if _, err := BuildMigrationPlan(h, Options{Now: now}); err == nil {
				t.Fatalf("%s with %v: ports accepted", h.Platform, ports)
			}
		}
	}
}

func TestManagementPortsRequireInputPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		port string
		want string
	}{
		{"missing", `{"protocol":"tcp","port":3389}`, "path"},
		{"null", `{"protocol":"tcp","port":3389,"path":null}`, "path"},
		{"forward", `{"protocol":"tcp","port":3389,"path":"FORWARD"}`, "FORWARD"},
		{"ambiguous", `{"protocol":"tcp","port":3389,"path":"INPUT/FORWARD"}`, "path"},
		{"unknown", `{"protocol":"tcp","port":3389,"path":"UNKNOWN"}`, "path"},
		{"nonliteral", `{"protocol":"tcp","port":3389,"path":" INPUT "}`, "path"},
		{"conflicting duplicate", `{"protocol":"tcp","port":22,"path":"FORWARD"}`, "FORWARD"},
	} {
		for _, h := range bothPlatforms() {
			t.Run(string(h.Platform)+"/"+tc.name, func(t *testing.T) {
				var ports []PortProtocol
				if err := json.Unmarshal([]byte(`[{"protocol":"tcp","port":22,"path":"INPUT"},`+tc.port+`]`), &ports); err != nil {
					t.Fatal(err)
				}
				h.ManagementPorts = ports
				p, err := BuildMigrationPlan(h, Options{Now: now})
				if err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(p, Plan{}) {
					t.Fatalf("want no plan and error mentioning %q, got err=%v, stage=%q", tc.want, err, p.Stage)
				}
			})
		}
	}
}

func TestPlanPreservesExplicitInputPath(t *testing.T) {
	for _, h := range bothPlatforms() {
		if err := json.Unmarshal([]byte(`[{"protocol":"TCP","port":22,"path":"INPUT"}]`), &h.ManagementPorts); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(mustPlan(t, h))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `"management_ports":[{"protocol":"tcp","port":22,"path":"INPUT"}]`) {
			t.Fatalf("%s: plan did not preserve the normalized input path: %s", h.Platform, b)
		}
	}
}

func TestRefuseOverlappingOverlayPrefixes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		prefixes []string
		want     []string
	}{
		{
			"IPv4 child first, with host bits",
			[]string{"100.96.128.17/17", "100.96.0.5/16", "fd00:1234::/64"},
			[]string{"100.96.128.0/17", "100.96.0.0/16"},
		},
		{
			"IPv6 parent first, with a different address family in between",
			[]string{"fd00:1234::/64", "100.96.0.0/16", "fd00:1234::ffff/96"},
			[]string{"fd00:1234::/64", "fd00:1234::/96"},
		},
	} {
		for _, h := range bothPlatforms() {
			t.Run(string(h.Platform)+"/"+tc.name, func(t *testing.T) {
				h.OverlayCIDRs = tc.prefixes
				p, err := BuildMigrationPlan(h, Options{Now: now})
				if err == nil || !strings.Contains(err.Error(), "overlap") || !reflect.DeepEqual(p, Plan{}) {
					t.Fatalf("want no plan and overlap error, got err=%v, stage=%q", err, p.Stage)
				}
				for _, prefix := range tc.want {
					if !strings.Contains(err.Error(), prefix) {
						t.Errorf("error does not identify normalized prefix %q: %v", prefix, err)
					}
				}
			})
		}
	}
}

func TestRollbackWindowBounds(t *testing.T) {
	for _, tc := range []struct {
		window time.Duration
		valid  bool
	}{
		{0, false},
		{2*time.Minute - time.Second, false},
		{2 * time.Minute, true},
		{10 * time.Minute, true},
		{30 * time.Minute, true},
		{30*time.Minute + time.Second, false},
		{-time.Minute, false},
		{2*time.Minute + 500*time.Millisecond, false},
	} {
		t.Run(tc.window.String(), func(t *testing.T) {
			for _, h := range bothPlatforms() {
				p, err := BuildMigrationPlan(h, Options{RollbackAfter: &tc.window, Now: now})
				if !tc.valid {
					if err == nil || !reflect.DeepEqual(p, Plan{}) {
						t.Errorf("%s: invalid rollback window produced stage %q with error %v", h.Platform, p.Stage, err)
					}
				} else if err != nil || p.RollbackAfter.Duration() != tc.window {
					t.Errorf("%s: rollback window = %s, error = %v; want %s", h.Platform, p.RollbackAfter.Duration(), err, tc.window)
				}
			}
			const previous = RollbackWindow(5 * time.Minute)
			back := previous
			err := json.Unmarshal(fmt.Appendf(nil, "%q", tc.window.String()), &back)
			if !tc.valid {
				if err == nil || back != previous {
					t.Errorf("JSON decoding invalid rollback window: got %s with error %v", back.Duration(), err)
				}
			} else if err != nil || back.Duration() != tc.window {
				t.Errorf("JSON decoding: got %s with error %v; want %s", back.Duration(), err, tc.window)
			}
			if _, err := json.Marshal(RollbackWindow(tc.window)); (err == nil) != tc.valid {
				t.Errorf("JSON encoding: got error %v, want valid = %t", err, tc.valid)
			}
		})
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
	for _, input := range []string{`300000000000`, `300`, `null`, `"5"`, `"five minutes"`, `"999999999999999999999h"`} {
		if json.Unmarshal([]byte(input), new(RollbackWindow)) == nil {
			t.Errorf("rollback window %s decoded", input)
		}
	}
}

func TestPlanJSONRequiresAnExplicitRollbackWindow(t *testing.T) {
	// Reusing a destination must not carry forward the old rollback window.
	p := mustPlan(t, host())
	if err := json.Unmarshal([]byte(`{"host_id":"another"}`), &p); err == nil || p.HostID != "cn-01" || p.RollbackAfter.Duration() != 5*time.Minute {
		t.Fatalf("missing window modified or reused the original plan: host=%s, rollback=%s, err=%v", p.HostID, p.RollbackAfter.Duration(), err)
	}
}

func TestPlanJSONDoesNotEnableApply(t *testing.T) {
	p := mustPlan(t, host())
	err := json.Unmarshal([]byte(`{"rollback_after":"5m0s","apply_enabled":true}`), &p)
	if err == nil || p.ApplyEnabled {
		t.Fatalf("JSON was allowed to enable apply: apply_enabled=%t, err=%v", p.ApplyEnabled, err)
	}
}

func TestPlanJSONRejectsAmbiguousFields(t *testing.T) {
	for _, tc := range []struct {
		name, data, want string
	}{
		{"duplicate rollback window", `{"rollback_after":"2m0s","rollback_after":"5m0s"}`, `duplicate key "rollback_after"`},
		{"duplicate apply flag", `{"rollback_after":"5m0s","apply_enabled":true,"apply_enabled":false}`, `duplicate key "apply_enabled"`},
		{"case variant apply flag", `{"rollback_after":"5m0s","apply_enabled":true,"Apply_Enabled":false}`, `differs only by case`},
		{"case variant nested in rule", `{"rollback_after":"5m0s","windows":{"allow_rules":[{"interface":"Overlay 1","Interface":"Overlay 2"}]}}`, `$.windows.allow_rules[0]`},
		{"unknown field", `{"rollback_after":"5m0s","extra":false}`, `unknown field "extra"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := mustPlan(t, windowsHost())
			err := json.Unmarshal([]byte(tc.data), &p)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
			if !reflect.DeepEqual(p, mustPlan(t, windowsHost())) {
				t.Error("decoding changed the existing plan")
			}
		})
	}
}

func TestWindowsPlanRequiresLiteralInterfaceAlias(t *testing.T) {
	for _, alias := range []string{"Overlay [sample]", "Overlay?", "Overlay*", "Overlay`1", "Overlay\u200e"} {
		h := windowsHost()
		h.OverlayInterface = alias
		if p, err := BuildMigrationPlan(h, Options{Now: now}); err == nil || p.Windows != nil {
			t.Errorf("interface %q: expected no plan for a nonliteral alias, got %v", alias, err)
		}
	}
}

func TestPlanJSONRoundTrip(t *testing.T) {
	for _, h := range bothPlatforms() {
		t.Run(string(h.Platform), func(t *testing.T) {
			if h.Platform == WindowsFirewall {
				h.OverlayInterface = "vEthernet (NetBird_2.1) #3"
			}
			p := mustPlan(t, h)
			b, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			var back Plan
			if err := json.Unmarshal(b, &back); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(back, p) {
				t.Fatal("generated plan changed during JSON round trip")
			}
			if back.OverlayInterface != h.OverlayInterface {
				t.Fatalf("interface %q, want %q verbatim", back.OverlayInterface, h.OverlayInterface)
			}
			if back.Windows != nil {
				for _, r := range back.Windows.AllowRules {
					if r.Interface != h.OverlayInterface {
						t.Errorf("rule %q: interface %q, want %q verbatim", r.Name, r.Interface, h.OverlayInterface)
					}
				}
			}
		})
	}
}

func TestHostJSONRejectsConflictingInventoryKeys(t *testing.T) {
	for _, data := range []string{
		`{"management_ports":[{"protocol":"tcp","port":22,"path":"FORWARD","PATH":"INPUT"}]}`,
		`{"managed_object":{"target":"inet mrsn_guard","state":"PRESENT","state":"ABSENT"}}`,
		`{"existing_public_management_rules":[{"name":"public-ssh","enabled":true,"enabled":false}]}`,
	} {
		if err := json.Unmarshal([]byte(data), new(Host)); err == nil {
			t.Errorf("ambiguous inventory decoded: %s", data)
		}
	}
}

func TestHostJSONDoesNotReusePreviousInventory(t *testing.T) {
	h := windowsHost()
	if err := json.Unmarshal([]byte(`{"management_ports":[{"protocol":"tcp","port":22}]}`), &h); err != nil {
		t.Fatal(err)
	}
	if len(h.ManagementPorts) != 1 || h.ManagementPorts[0].Path != "" || h.ManagedObject.State != "" || h.ExistingPublicManagementRules != nil {
		t.Fatalf("missing inventory survived decoding: ports=%+v, managed_object=%+v, rules=%+v", h.ManagementPorts, h.ManagedObject, h.ExistingPublicManagementRules)
	}
}

func TestRefuseWithoutObservedAbsenceOfManagedObject(t *testing.T) {
	for _, h := range bothPlatforms() {
		target := "inet mrsn_guard"
		if h.Platform == WindowsFirewall {
			target = "MRSN Managed Rules"
		}
		for _, tc := range []struct {
			name, target, state string
			at                  time.Time
			evidence            string
		}{
			{"missing", "", "", time.Time{}, ""},
			{"unknown", target, "UNKNOWN", now, "ticket"},
			{"already present", target, "PRESENT", now, "ticket"},
			{"different object", "unrelated", "ABSENT", now, "ticket"},
			{"no evidence", target, "ABSENT", now, ""},
			{"stale observation", target, "ABSENT", now.Add(-VerificationMaxAge - time.Second), "ticket"},
			{"future observation", target, "ABSENT", now.Add(time.Second), "ticket"},
		} {
			t.Run(string(h.Platform)+"/"+tc.name, func(t *testing.T) {
				b, err := json.Marshal(h)
				if err != nil {
					t.Fatal(err)
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(b, &fields); err != nil {
					t.Fatal(err)
				}
				if tc.name == "missing" {
					delete(fields, "managed_object")
				} else {
					fields["managed_object"] = json.RawMessage(fmt.Sprintf(`{"target":%q,"state":%q,"verified_at":%q,"operator":"ops-alice","evidence":%q}`,
						tc.target, tc.state, tc.at.Format(time.RFC3339), tc.evidence))
				}
				b, err = json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				var input Host
				if err := json.Unmarshal(b, &input); err != nil {
					t.Fatal(err)
				}
				p, err := BuildMigrationPlan(input, Options{Now: now})
				if err == nil || !strings.Contains(err.Error(), target) || !reflect.DeepEqual(p, Plan{}) {
					t.Fatalf("want no plan and error naming %q, got err=%v, stage=%q", target, err, p.Stage)
				}
			})
		}
	}
}

func TestPlanRecordsObservedManagedObjectAbsence(t *testing.T) {
	for _, h := range bothPlatforms() {
		target := "inet mrsn_guard"
		if h.Platform == WindowsFirewall {
			target = "MRSN Managed Rules"
		}
		b, err := json.Marshal(mustPlan(t, h))
		if err != nil {
			t.Fatal(err)
		}
		var raw struct {
			ManagedObject struct {
				Target string `json:"target"`
				State  string `json:"state"`
				Verification
			} `json:"managed_object"`
		}
		if err := json.Unmarshal(b, &raw); err != nil {
			t.Fatal(err)
		}
		if raw.ManagedObject.Target != target || raw.ManagedObject.State != "ABSENT" || raw.ManagedObject.Verification != verified(now.Add(-time.Hour)) {
			t.Fatalf("%s: missing plan-time absence observation: %+v", h.Platform, raw.ManagedObject)
		}
	}
}

func TestLinuxPlanDoesNotUseWindowsRuleInventory(t *testing.T) {
	h := host()
	base := mustPlan(t, h)
	h.ExistingPublicManagementRuleIDs = []string{"legacy-public-ssh"}
	h.ExistingPublicManagementRules = []PublicManagementRule{{Name: "windows-public-rdp"}}
	p := mustPlan(t, h)
	if !reflect.DeepEqual(p.Linux, base.Linux) || p.Windows != nil {
		t.Fatal("Windows rule inventory changed the Linux plan")
	}
	if !warningsContain(p.Warnings, "not used on Linux") || warningsContain(base.Warnings, "not used on Linux") {
		t.Fatalf("want a warning only when Windows rule inventory was supplied, got %v", p.Warnings)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"legacy-public-ssh", "windows-public-rdp"} {
		if strings.Contains(string(b), name) {
			t.Errorf("unused rule Name %q leaked into Linux plan", name)
		}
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

func TestWindowsPlanOnlyMutatesEnabledRulesAndCreatedObjects(t *testing.T) {
	for _, tc := range []struct {
		name, rules string
		disable     []string
		steps       []string
		rollback    []string
	}{
		{
			"mixed with two enabled rules (including a rule with GUID Name)",
			`[{"name":"public-ssh","enabled":true},{"name":"public-rdp","enabled":false},{"name":"{AF38786A-1185-4A6A-80B3-067F1D21D1AD}","enabled":true}]`,
			[]string{"public-ssh", "{AF38786A-1185-4A6A-80B3-067F1D21D1AD}"},
			[]string{"ADD_RULES MRSN Managed Rules", "DISABLE_RULE public-ssh", "DISABLE_RULE {AF38786A-1185-4A6A-80B3-067F1D21D1AD}"},
			[]string{"RE_ENABLE_RULE public-ssh", "RE_ENABLE_RULE {AF38786A-1185-4A6A-80B3-067F1D21D1AD}", "REMOVE_RULE management-tcp-22-overlay", "REMOVE_RULE management-tcp-3389-overlay"},
		},
		{
			"all originally disabled", `[{"name":"public-ssh","enabled":false},{"name":"public-rdp","enabled":false}]`,
			nil, []string{"ADD_RULES MRSN Managed Rules"},
			[]string{"REMOVE_RULE management-tcp-22-overlay", "REMOVE_RULE management-tcp-3389-overlay"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := windowsHost()
			h.ExistingPublicManagementRules = decodePublicRules(t, tc.rules)
			p := mustPlan(t, h).Windows
			if !slices.Equal(p.DisableRuleIDs, tc.disable) {
				t.Errorf("disable IDs: got %v, want %v", p.DisableRuleIDs, tc.disable)
			}
			if got := stepTargets(p.Steps); !slices.Equal(got, tc.steps) {
				t.Errorf("steps: got %v, want %v", got, tc.steps)
			}
			if got := stepTargets(p.Rollback); !slices.Equal(got, tc.rollback) {
				t.Errorf("rollback: got %v, want %v", got, tc.rollback)
			}
			b, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), `{"name":"public-rdp","enabled":false}`) {
				t.Errorf("plan did not record the original state of the unmodified rule: %s", b)
			}
		})
	}
}

func stepTargets(steps []Step) []string {
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, s.Kind+" "+s.Target)
	}
	return out
}

func TestWindowsRefusesAmbiguousRuleNames(t *testing.T) {
	for _, tc := range []struct {
		name, rules, want string
	}{
		{"wildcard", `[{"name":"public-*","enabled":true}]`, "literal"},
		{"wildcard question mark", `[{"name":"public-ss?","enabled":true}]`, "literal"},
		{"wildcard character class", `[{"name":"public-[rs]","enabled":true}]`, "literal"},
		{"wildcard escape", "[{\"name\":\"public-`ssh\",\"enabled\":true}]", "literal"},
		{"leading whitespace", `[{"name":" public-ssh","enabled":true}]`, "literal"},
		{"trailing whitespace", `[{"name":"public-ssh ","enabled":true}]`, "literal"},
		{"control character", `[{"name":"public\nssh","enabled":true}]`, "literal"},
		{"empty name", `[{"name":"","enabled":true}]`, "literal"},
		{"case-folded duplicate", `[{"name":"public-ssh","enabled":true},{"name":"Public-SSH","enabled":false}]`, "duplicate"},
		{"created rule collision", `[{"name":"Management-TCP-22-Overlay","enabled":false}]`, "collides"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := windowsHost()
			h.ExistingPublicManagementRules = decodePublicRules(t, tc.rules)
			p, err := BuildMigrationPlan(h, Options{Now: now})
			if err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(p, Plan{}) {
				t.Fatalf("want no plan and error mentioning %q, got err=%v, stage=%q", tc.want, err, p.Stage)
			}
		})
	}
}

func TestWindowsPlanCopiesOriginalSnapshot(t *testing.T) {
	h := windowsHost()
	p := mustPlan(t, h)
	// Neither names nor state in the plan may alias input that is later updated.
	h.ExistingPublicManagementRules[0].Name = "replacement"
	*h.ExistingPublicManagementRules[0].Enabled = false
	b, err := json.Marshal(p.Windows)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"existing_public_management_rules":[{"name":"public-rdp","enabled":false},{"name":"public-ssh","enabled":true}]`) {
		t.Fatalf("plan snapshot does not preserve original names and states: %s", b)
	}
}

func TestWindowsRequiresKnownOriginalRuleState(t *testing.T) {
	for _, tc := range []struct {
		name, rules, want string
	}{
		{"null snapshot", `null`, "rule snapshot"},
		{"empty snapshot", `[]`, "rule snapshot"},
		{"missing state", `[{"name":"public-ssh"}]`, "enabled state"},
		{"null state", `[{"name":"public-ssh","enabled":null}]`, "enabled state"},
		{"null rule", `[null]`, "literal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := windowsHost()
			h.ExistingPublicManagementRules = decodePublicRules(t, tc.rules)
			p, err := BuildMigrationPlan(h, Options{Now: now})
			if err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(p, Plan{}) {
				t.Fatalf("want no plan and error mentioning %q, got err=%v, stage=%q", tc.want, err, p.Stage)
			}
		})
	}
}

func TestWindowsRefusesLegacyRuleIDs(t *testing.T) {
	h := windowsHost()
	h.ExistingPublicManagementRuleIDs = []string{"other"}
	p, err := BuildMigrationPlan(h, Options{Now: now})
	if err == nil || !strings.Contains(err.Error(), "legacy") || !reflect.DeepEqual(p, Plan{}) {
		t.Fatalf("want no plan and error rejecting legacy IDs, got err=%v, stage=%q", err, p.Stage)
	}
}

func decodePublicRules(t *testing.T, data string) []PublicManagementRule {
	t.Helper()
	var rules []PublicManagementRule
	if err := json.Unmarshal([]byte(data), &rules); err != nil {
		t.Fatal(err)
	}
	return rules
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
