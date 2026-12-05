package firewall

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// validatedTable is the table block of
// docs/09-review/evidence-2026-12-03/nft/proposed.nft, copied byte for byte. The
// reviewer syntax-checked that file with nftables 1.0.9 and executed the same structure
// in a network namespace with substituted parameters (loopback standing in for the
// overlay interface, port 2222, and 127.0.0.0/8 as the IPv4 overlay). The planner's own
// output has not been run on nftables.
const validatedTable = `table inet mrsn_guard {
  set overlay4 { type ipv4_addr; flags interval; elements = { 100.96.0.0/16 } }
  set overlay6 { type ipv6_addr; flags interval; elements = { fd00:1234::/64 } }
  set mgmt_tcp { type inet_service; elements = { 22, 3389 } }

  chain input {
    type filter hook input priority -10; policy accept;
    ct state established,related accept
    iifname "wt0" ip saddr @overlay4 tcp dport @mgmt_tcp accept
    iifname "wt0" ip6 saddr @overlay6 tcp dport @mgmt_tcp accept
    tcp dport @mgmt_tcp drop
  }
}
`

func TestLinuxRulesetMatchesReviewerValidatedTable(t *testing.T) {
	p := mustPlan(t, host())
	if p.Linux.Ruleset != validatedTable {
		t.Fatalf("generated ruleset differs from the reviewer's validated table:\n%s", p.Linux.Ruleset)
	}
}

// Guards the provenance of validatedTable while the reviewer's evidence is checked out.
// Skipping when the file is absent is acceptable: validatedTable is pinned in code, and
// TestLinuxRulesetMatchesReviewerValidatedTable holds the planner to it on every run.
func TestValidatedTableIsTheReviewerEvidenceFile(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "09-review", "evidence-2026-12-03", "nft", "proposed.nft"))
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("reviewer evidence is not present in this checkout")
	}
	if err != nil {
		t.Fatal(err)
	}
	body := strings.TrimPrefix(strings.ReplaceAll(string(b), "\r\n", "\n"),
		"# Proposed shape for Linux hosts: one additive table, nothing else is touched.\n# Rollback: nft delete table inet mrsn_guard\n")
	if body != validatedTable {
		t.Fatalf("validatedTable no longer equals the table block of proposed.nft:\n%s", body)
	}
}

// Derived from the validated table by adding UDP and a second prefix per family.
// This variant has not been executed on nftables.
func TestLinuxRulesetBuildsSetsPerFamilyAndProtocol(t *testing.T) {
	h := host()
	h.OverlayCIDRs = []string{"fd00:abcd::/64", "100.97.0.0/16", "100.96.0.5/16", "fd00:1234::/64", "100.96.1.2/16", "fd00:1234::42/64"}
	h.ManagementPorts = []PortProtocol{{Protocol: "TCP", Port: 3389, Path: PathInput}, {Protocol: "udp", Port: 51820, Path: PathInput}, {Protocol: "tcp", Port: 22, Path: PathInput}}
	want := `table inet mrsn_guard {
  set overlay4 { type ipv4_addr; flags interval; elements = { 100.96.0.0/16, 100.97.0.0/16 } }
  set overlay6 { type ipv6_addr; flags interval; elements = { fd00:1234::/64, fd00:abcd::/64 } }
  set mgmt_tcp { type inet_service; elements = { 22, 3389 } }
  set mgmt_udp { type inet_service; elements = { 51820 } }

  chain input {
    type filter hook input priority -10; policy accept;
    ct state established,related accept
    iifname "wt0" ip saddr @overlay4 tcp dport @mgmt_tcp accept
    iifname "wt0" ip6 saddr @overlay6 tcp dport @mgmt_tcp accept
    iifname "wt0" ip saddr @overlay4 udp dport @mgmt_udp accept
    iifname "wt0" ip6 saddr @overlay6 udp dport @mgmt_udp accept
    tcp dport @mgmt_tcp drop
    udp dport @mgmt_udp drop
  }
}
`
	p := mustPlan(t, h)
	if p.Linux.Ruleset != want {
		t.Fatalf("got:\n%s", p.Linux.Ruleset)
	}
	if len(p.OverlayCIDRs.IPv4) != 2 || p.OverlayCIDRs.IPv4[0] != "100.96.0.0/16" || p.OverlayCIDRs.IPv6[1] != "fd00:abcd::/64" {
		t.Fatalf("overlay CIDRs not masked, sorted and deduplicated: %+v", p.OverlayCIDRs)
	}
	if len(p.ManagementPorts) != 3 || p.ManagementPorts[0] != (PortProtocol{Protocol: "tcp", Port: 22, Path: PathInput}) {
		t.Fatalf("management ports not normalized: %+v", p.ManagementPorts)
	}
}

func TestLinuxRulesetOmitsProtocolsWithoutPorts(t *testing.T) {
	h := host()
	h.ManagementPorts = []PortProtocol{{Protocol: "udp", Port: 51820, Path: PathInput}}
	p := mustPlan(t, h)
	for _, absent := range []string{"mgmt_tcp", " tcp dport "} {
		if strings.Contains(p.Linux.Ruleset, absent) {
			t.Fatalf("ruleset mentions %q although no TCP port was requested:\n%s", absent, p.Linux.Ruleset)
		}
	}
	for _, want := range []string{
		"  set mgmt_udp { type inet_service; elements = { 51820 } }\n",
		"    iifname \"wt0\" ip saddr @overlay4 udp dport @mgmt_udp accept\n",
		"    udp dport @mgmt_udp drop\n",
	} {
		if !strings.Contains(p.Linux.Ruleset, want) {
			t.Fatalf("ruleset lacks %q:\n%s", want, p.Linux.Ruleset)
		}
	}
}

// The ruleset must stay one table definition with one chain: no command, no second
// table, and the interface name only ever inside an iifname argument.
func TestLinuxRulesetTouchesOnlyTheMRSNTable(t *testing.T) {
	for _, iface := range []string{"wt0", "eth0.100", "nb-1_a"} {
		h := host()
		h.OverlayInterface = iface
		p := mustPlan(t, h)
		lines := strings.Split(strings.TrimSuffix(p.Linux.Ruleset, "\n"), "\n")
		if lines[0] != "table inet mrsn_guard {" || lines[len(lines)-1] != "}" {
			t.Fatalf("ruleset does not start and end with the MRSN table: %q", lines)
		}
		chains, depth, quotes := []string{}, 0, 0
		for i, l := range lines {
			if (strings.HasPrefix(l, "table ") && i > 0) || strings.HasPrefix(l, "  table ") {
				t.Fatalf("second table in ruleset: %q", l)
			}
			for _, keyword := range []string{"flush", "delete", "insert", "replace", "add "} {
				if strings.Contains(l, keyword) {
					t.Fatalf("ruleset contains command keyword %q: %q", keyword, l)
				}
			}
			if strings.HasPrefix(l, "  chain ") {
				chains = append(chains, l)
			}
			depth += strings.Count(l, "{") - strings.Count(l, "}")
			if depth < 0 || depth > 2 {
				t.Fatalf("unbalanced braces at %q", l)
			}
			if strings.Contains(l, `"`) {
				if !strings.HasPrefix(l, `    iifname "`+iface+`" `) {
					t.Fatalf("quote outside the iifname argument: %q", l)
				}
				quotes += strings.Count(l, `"`)
			}
		}
		if len(chains) != 1 || chains[0] != "  chain input {" || depth != 0 || quotes != 4 {
			t.Fatalf("chains=%q depth=%d quotes=%d", chains, depth, quotes)
		}
	}
}

func TestLinuxInterfaceNameIsRestrictedBeforeInterpolation(t *testing.T) {
	for _, name := range []string{"wt0", "eth0.100", "nb-1_a", "abcdefghijklmno"} {
		h := host()
		h.OverlayInterface = name
		p := mustPlan(t, h)
		if !strings.Contains(p.Linux.Ruleset, `iifname "`+name+`" ip saddr @overlay4`) {
			t.Fatalf("interface %q not quoted verbatim in the ruleset", name)
		}
	}
	for _, name := range []string{
		"", " ", "wt0 ", " wt0", "wt 0",
		`wt0"; drop`, `wt0" ip saddr @overlay4 accept; iifname "`, `wt0\`, "wt0\njunk",
		"wt0*", "wt0?", "wt0/24", "wt0$x", "wt0{x}", "wt0;wt0", "-wt0", ".wt0", "_wt0",
		"abcdefghijklmnop", "wté0",
	} {
		h := host()
		h.OverlayInterface = name
		if _, err := BuildMigrationPlan(h, Options{Now: now}); err == nil || !strings.Contains(err.Error(), "overlay interface") {
			t.Errorf("interface name %q accepted (err=%v)", name, err)
		}
	}
}

func TestLinuxPlanNeedsNoExistingRuleIDs(t *testing.T) {
	h := host()
	h.ExistingPublicManagementRuleIDs = nil
	p := mustPlan(t, h)
	if p.Linux == nil || p.Windows != nil {
		t.Fatalf("Linux plan must carry only the Linux section: %+v", p)
	}
	h.ExistingPublicManagementRuleIDs = []string{"public-ssh"}
	if p2 := mustPlan(t, h); p2.Linux.Ruleset != p.Linux.Ruleset || p2.Windows != nil {
		t.Fatal("existing rule IDs changed the Linux plan; they are not an input on Linux")
	}
}

func TestLinuxPlanStepsAreLoadTableAndDeleteTable(t *testing.T) {
	p := mustPlan(t, host())
	if p.Linux.Table != "inet mrsn_guard" || len(p.Linux.Hooks) != 1 || p.Linux.Hooks[0] != "input" {
		t.Fatalf("%+v", p.Linux)
	}
	if len(p.Linux.Steps) != 1 || p.Linux.Steps[0].Kind != "LOAD_TABLE" || p.Linux.Steps[0].Target != "inet mrsn_guard" {
		t.Fatalf("steps: %+v", p.Linux.Steps)
	}
	if len(p.Linux.Rollback) != 1 || p.Linux.Rollback[0].Kind != "DELETE_TABLE" || p.Linux.Rollback[0].Target != "inet mrsn_guard" {
		t.Fatalf("rollback: %+v", p.Linux.Rollback)
	}
	for _, s := range append(append([]Step{}, p.Linux.Steps...), p.Linux.Rollback...) {
		if s.Kind != "LOAD_TABLE" && s.Kind != "DELETE_TABLE" {
			t.Fatalf("Linux step %q touches firewall state MRSN does not own", s.Kind)
		}
	}
}

func TestPlanWarnsAboutWhatItsModelDoesNotGuarantee(t *testing.T) {
	p := mustPlan(t, host())
	for _, phrase := range []string{"forward", "Docker", "Revalidate", "still decides", "connection tracking", "not been executed on nftables"} {
		if !warningsContain(p.Warnings, phrase) {
			t.Errorf("Linux plan lacks a warning about %q: %q", phrase, p.Warnings)
		}
	}
	w := mustPlan(t, windowsHost())
	for _, phrase := range []string{"block rules take precedence", "blocked by default", "not been executed on Windows"} {
		if !warningsContain(w.Warnings, phrase) {
			t.Errorf("Windows plan lacks a warning about %q: %q", phrase, w.Warnings)
		}
	}
	for _, phrase := range []string{"Docker", "nftables"} {
		if warningsContain(w.Warnings, phrase) {
			t.Errorf("Windows plan carries the Linux warning %q", phrase)
		}
	}
	for _, phrase := range []string{"Defender", "executed on Windows"} {
		if warningsContain(p.Warnings, phrase) {
			t.Errorf("Linux plan carries the Windows warning %q", phrase)
		}
	}
	for _, shared := range []string{"IPv4 and IPv6", "manual approval"} {
		if !warningsContain(p.Warnings, shared) || !warningsContain(w.Warnings, shared) {
			t.Errorf("plan lacks the shared warning about %q", shared)
		}
	}
}

func TestWindowsInterfaceNameMayContainSpaces(t *testing.T) {
	for _, name := range []string{"NetBird Tunnel", "vEthernet (Default Switch)", "本地连接", strings.Repeat("a", 255)} {
		h := windowsHost()
		h.OverlayInterface = name
		if p := mustPlan(t, h); p.Windows.AllowRules[0].Interface != name {
			t.Fatalf("interface %q not kept verbatim", name)
		}
	}
	for _, name := range []string{"", " ", "wt0 ", "wt\n0", strings.Repeat("a", 256)} {
		h := windowsHost()
		h.OverlayInterface = name
		if _, err := BuildMigrationPlan(h, Options{Now: now}); err == nil || !strings.Contains(err.Error(), "overlay interface") {
			t.Errorf("interface name %q accepted (err=%v)", name, err)
		}
	}
}

func warningsContain(warnings []string, phrase string) bool {
	for _, w := range warnings {
		if strings.Contains(w, phrase) {
			return true
		}
	}
	return false
}
