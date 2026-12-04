package firewall

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type Platform string

const (
	LinuxNFT        Platform = "LINUX_NFTABLES"
	WindowsFirewall Platform = "WINDOWS_DEFENDER_FIREWALL"
)

const (
	// LinuxTable is the only firewall object the Linux plan adds or removes.
	LinuxTable = "inet mrsn_guard"
	// WindowsRuleGroup is the only firewall object the Windows plan adds or removes.
	WindowsRuleGroup = "MRSN Managed Rules"
	// VerificationMaxAge is how long a Verification stays valid before a plan is built.
	VerificationMaxAge = 24 * time.Hour
)

type PortProtocol struct {
	Protocol string `json:"protocol"`
	Port     uint16 `json:"port"`
}

// Verification records who checked a precondition, when, and where the evidence is.
// A plan needs both checks dated no more than VerificationMaxAge before Options.Now,
// and never after it.
type Verification struct {
	VerifiedAt time.Time `json:"verified_at"`
	Operator   string    `json:"operator"`
	Evidence   string    `json:"evidence"`
}

// Host is the inventoried input for one host. ExistingPublicManagementRuleIDs is a
// Windows input only: required there, ignored on Linux (with a warning when supplied),
// which never disables rules it does not own.
type Host struct {
	ID                              string         `json:"id"`
	Platform                        Platform       `json:"platform"`
	OverlayInterface                string         `json:"overlay_interface"`
	OverlayCIDRs                    []string       `json:"overlay_cidrs"`
	ManagementPorts                 []PortProtocol `json:"management_ports"`
	ExistingPublicManagementRuleIDs []string       `json:"existing_public_management_rule_ids"`
	OverlayConnectivityVerified     Verification   `json:"overlay_connectivity_verified"`
	ConsoleRecoveryVerified         Verification   `json:"console_recovery_verified"`
}

type Options struct {
	RollbackAfter time.Duration
	// Now is the reference time for the verification validity window and is recorded as
	// Plan.EvaluatedAt. It is required: the planner never reads the system clock.
	Now time.Time
}

type OverlayCIDRs struct {
	IPv4 []string `json:"ipv4"`
	IPv6 []string `json:"ipv6"`
}

type Step struct {
	Kind    string `json:"kind"`
	Target  string `json:"target"`
	Comment string `json:"comment"`
}

type Rule struct {
	Name        string   `json:"name"`
	Direction   string   `json:"direction"`
	Action      string   `json:"action"`
	Interface   string   `json:"interface"`
	SourceCIDRs []string `json:"source_cidrs"`
	Protocol    string   `json:"protocol"`
	Port        uint16   `json:"port"`
	Comment     string   `json:"comment"`
}

type Verifications struct {
	OverlayConnectivity Verification `json:"overlay_connectivity"`
	ConsoleRecovery     Verification `json:"console_recovery"`
}

// LinuxPlan adds one MRSN-owned nftables table and changes nothing else. Hooks lists
// the netfilter hooks the table filters; "forward" is absent on purpose, because ports
// that reach the host through DNAT, such as Docker-published ports, are not covered.
type LinuxPlan struct {
	Table    string   `json:"table"`
	Ruleset  string   `json:"ruleset"`
	Hooks    []string `json:"hooks"`
	Steps    []Step   `json:"steps"`
	Rollback []Step   `json:"rollback"`
}

// WindowsPlan adds overlay-scoped allow rules and disables exactly the inventoried
// public management rules; block rules take precedence over allow rules there.
type WindowsPlan struct {
	RuleGroup      string   `json:"rule_group"`
	AllowRules     []Rule   `json:"allow_rules"`
	DisableRuleIDs []string `json:"disable_rule_ids"`
	Steps          []Step   `json:"steps"`
	Rollback       []Step   `json:"rollback"`
}

// Plan is the reviewable output. Exactly one of Linux and Windows is set, matching Platform.
type Plan struct {
	HostID                 string         `json:"host_id"`
	Platform               Platform       `json:"platform"`
	Stage                  string         `json:"stage"`
	OverlayInterface       string         `json:"overlay_interface"`
	OverlayCIDRs           OverlayCIDRs   `json:"overlay_cidrs"`
	ManagementPorts        []PortProtocol `json:"management_ports"`
	EvaluatedAt            time.Time      `json:"evaluated_at"`
	Verified               Verifications  `json:"verified"`
	Linux                  *LinuxPlan     `json:"linux"`
	Windows                *WindowsPlan   `json:"windows"`
	RollbackAfter          RollbackWindow `json:"rollback_after"`
	RequiresManualApproval bool           `json:"requires_manual_approval"`
	ApplyEnabled           bool           `json:"apply_enabled"`
	Warnings               []string       `json:"warnings"`
}

// RollbackWindow is a whole number of seconds, serialized as a duration string such as "5m0s".
type RollbackWindow time.Duration

func (w RollbackWindow) Duration() time.Duration { return time.Duration(w) }

func (w RollbackWindow) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(w).String()) }

func (w *RollbackWindow) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("rollback window must be a duration string such as \"5m0s\": %w", err)
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("rollback window must be a duration string such as \"5m0s\": %w", err)
	}
	*w = RollbackWindow(d)
	return nil
}

// BuildMigrationPlan creates a reviewable plan for moving SSH/RDP management access
// behind the overlay. It executes nothing, and ApplyEnabled is always false.
//
// The platforms get different models because their firewalls behave differently.
// Linux: one additive MRSN-owned nftables table drops the management ports from every
// source except the overlay. Existing rules are neither needed as input nor changed,
// and rollback deletes the table. Windows: inbound is blocked by default and block
// rules beat allow rules, so the public port can only be closed by disabling the exact
// inventoried public allow rules, while scoped MRSN allow rules keep the overlay path.
func BuildMigrationPlan(h Host, o Options) (Plan, error) {
	if strings.TrimSpace(h.ID) == "" {
		return Plan{}, fmt.Errorf("host ID is required")
	}
	if h.Platform != LinuxNFT && h.Platform != WindowsFirewall {
		return Plan{}, fmt.Errorf("unsupported platform %q", h.Platform)
	}
	if !validOverlayInterface(h.Platform, h.OverlayInterface) {
		return Plan{}, fmt.Errorf("invalid overlay interface name %q", h.OverlayInterface)
	}
	cidrs, err := parseOverlayCIDRs(h.OverlayCIDRs)
	if err != nil {
		return Plan{}, err
	}
	ports, err := normalizePorts(h.ManagementPorts)
	if err != nil {
		return Plan{}, err
	}
	window, err := rollbackWindow(o.RollbackAfter)
	if err != nil {
		return Plan{}, err
	}
	if o.Now.IsZero() {
		return Plan{}, fmt.Errorf("refuse migration plan: Options.Now is required; the planner does not read the system clock")
	}
	if err := h.OverlayConnectivityVerified.check("overlay connectivity", o.Now); err != nil {
		return Plan{}, err
	}
	if err := h.ConsoleRecoveryVerified.check("out-of-band console recovery", o.Now); err != nil {
		return Plan{}, err
	}

	p := Plan{HostID: h.ID, Platform: h.Platform, Stage: "STAGED_MIGRATION_PLAN_ONLY", OverlayInterface: h.OverlayInterface, OverlayCIDRs: cidrs, ManagementPorts: ports,
		EvaluatedAt:   o.Now,
		Verified:      Verifications{OverlayConnectivity: h.OverlayConnectivityVerified, ConsoleRecovery: h.ConsoleRecoveryVerified},
		RollbackAfter: window, RequiresManualApproval: true,
		Warnings: []string{
			"This is a declarative plan only. Nothing is executed and no command is generated; apply_enabled stays false until a separate transaction engine exists.",
			"Apply requires manual approval and an independent rollback timer (systemd timer on Linux, Task Scheduler on Windows) armed for rollback_after before the first change.",
			"Keep the provider console session open during the canary rollout.",
			"Verify management login over both IPv4 and IPv6 of the overlay before applying.",
			"Do not infer service authorization from overlay reachability; NetBird/MRSN ACLs remain mandatory.",
		}}
	switch h.Platform {
	case LinuxNFT:
		p.Linux = linuxPlan(h.OverlayInterface, cidrs, ports)
		p.Warnings = append(p.Warnings,
			"An accept in this table only ends evaluation of this table; the host's own firewall still decides whether overlay traffic is allowed. Do not change other rules to compensate: if overlay login fails after the table is loaded, wait for rollback.",
			"ct state established,related accept keeps sessions that were established before the table was loaded; close public sessions after verifying overlay login. This relies on connection tracking and has not been measured.",
			"Only the input hook is filtered. Ports published by Docker or by anything else that DNATs them arrive on the forward path with the port already rewritten, so they stay publicly reachable. Dropping them by ct original proto-dst in a forward chain was only syntax-checked by the reviewer, never executed, and is not generated here.",
			"The generated ruleset has not been executed on nftables. For a TCP-only input it is byte-identical to the reviewer's validated table, which was executed once in a network namespace with the loopback interface in place of the overlay interface; other inputs and a real overlay interface are untested.",
		)
		if ids := suppliedRuleIDs(h.ExistingPublicManagementRuleIDs); len(ids) > 0 {
			p.Warnings = append(p.Warnings, fmt.Sprintf("existing_public_management_rule_ids (%s) are not used on Linux and appear nowhere else in this plan: the Linux model adds one MRSN-owned table and never disables or changes any other rule. No inventory of public rules is needed on Linux.", strings.Join(ids, ", ")))
		}
	case WindowsFirewall:
		ids, err := normalizeRuleIDs(h.ExistingPublicManagementRuleIDs)
		if err != nil {
			return Plan{}, err
		}
		p.Windows = windowsPlan(h.OverlayInterface, cidrs, ports, ids)
		p.Warnings = append(p.Warnings,
			"Windows Defender Firewall: block rules take precedence over allow rules, so MRSN cannot close the public port with a block rule of its own. The port closes only when the inventoried public allow rules are disabled.",
			"Windows Defender Firewall blocks inbound by default and allow rules are exceptions. The executor must confirm it is the active firewall, that inbound is blocked by default on every profile, and that no explicit block rule overlaps the management ports: a block rule would cut the overlay path as well. A third-party firewall or an allow-by-default profile is not covered.",
			"This model has not been executed on Windows.",
		)
	}
	return p, nil
}

func (v Verification) check(what string, now time.Time) error {
	switch {
	case v.VerifiedAt.IsZero():
		return fmt.Errorf("refuse migration plan: %s has not been verified (need verified_at, operator and evidence)", what)
	case v.VerifiedAt.After(now):
		return fmt.Errorf("refuse migration plan: %s verification is dated in the future (%s)", what, v.VerifiedAt.Format(time.RFC3339))
	case now.Sub(v.VerifiedAt) > VerificationMaxAge:
		return fmt.Errorf("refuse migration plan: %s verification is stale (verified at %s, valid for %s)", what, v.VerifiedAt.Format(time.RFC3339), VerificationMaxAge)
	case strings.TrimSpace(v.Operator) == "":
		return fmt.Errorf("refuse migration plan: %s verification has no operator", what)
	case strings.TrimSpace(v.Evidence) == "":
		return fmt.Errorf("refuse migration plan: %s verification has no evidence reference", what)
	}
	return nil
}

func parseOverlayCIDRs(raw []string) (OverlayCIDRs, error) {
	var c OverlayCIDRs
	for _, r := range raw {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return OverlayCIDRs{}, fmt.Errorf("invalid overlay CIDR %q", r)
		}
		if p.Addr().Is4In6() {
			return OverlayCIDRs{}, fmt.Errorf("overlay CIDR %q is an IPv4-mapped IPv6 prefix; give the IPv4 prefix instead", r)
		}
		if p.Addr().Is4() {
			c.IPv4 = append(c.IPv4, p.Masked().String())
		} else {
			c.IPv6 = append(c.IPv6, p.Masked().String())
		}
	}
	sort.Strings(c.IPv4)
	sort.Strings(c.IPv6)
	c.IPv4, c.IPv6 = unique(c.IPv4), unique(c.IPv6)
	if len(c.IPv4) == 0 || len(c.IPv6) == 0 {
		return OverlayCIDRs{}, fmt.Errorf("overlay CIDRs must include both an IPv4 and an IPv6 prefix (dual-stack overlay is required)")
	}
	return c, nil
}

func normalizePorts(in []PortProtocol) ([]PortProtocol, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("management ports are required")
	}
	ports := append([]PortProtocol{}, in...)
	for i := range ports {
		ports[i].Protocol = strings.ToLower(ports[i].Protocol)
		if ports[i].Protocol != "tcp" && ports[i].Protocol != "udp" {
			return nil, fmt.Errorf("management protocol must be tcp or udp")
		}
		if ports[i].Port == 0 {
			return nil, fmt.Errorf("management port must be nonzero")
		}
	}
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].Protocol != ports[j].Protocol {
			return ports[i].Protocol < ports[j].Protocol
		}
		return ports[i].Port < ports[j].Port
	})
	for i := 1; i < len(ports); i++ {
		if ports[i] == ports[i-1] {
			return nil, fmt.Errorf("duplicate management port")
		}
	}
	return ports, nil
}

func normalizeRuleIDs(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("existing public management rule IDs are required on Windows: the public port can only be closed by disabling the rules that allow it")
	}
	ids := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, id := range in {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return nil, fmt.Errorf("empty or duplicate existing public management rule ID")
		}
		seen[id] = true
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func suppliedRuleIDs(in []string) []string {
	var ids []string
	for _, id := range in {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func rollbackWindow(d time.Duration) (RollbackWindow, error) {
	if d == 0 {
		d = 5 * time.Minute
	}
	if d < 2*time.Minute || d > 30*time.Minute {
		return 0, fmt.Errorf("rollback must be between 2 and 30 minutes")
	}
	if d%time.Second != 0 {
		return 0, fmt.Errorf("rollback must be a whole number of seconds")
	}
	return RollbackWindow(d), nil
}

// The interface name is interpolated into the nftables ruleset, so on Linux it is
// limited to characters that cannot end the quoted string or act as a wildcard.
// Windows aliases legitimately contain spaces and parentheses and are never put into
// text by this package, so they only need to be a sane single-line name.
func validOverlayInterface(p Platform, name string) bool {
	if name == "" || strings.TrimSpace(name) != name || !utf8.ValidString(name) {
		return false
	}
	if p == LinuxNFT {
		if len(name) > 15 {
			return false
		}
		for i, c := range name {
			alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
			if !alnum && !(i > 0 && (c == '.' || c == '_' || c == '-')) {
				return false
			}
		}
		return true
	}
	return p == WindowsFirewall && utf8.RuneCountInString(name) <= 255 && !strings.ContainsFunc(name, unicode.IsControl)
}

func linuxPlan(iface string, cidrs OverlayCIDRs, ports []PortProtocol) *LinuxPlan {
	return &LinuxPlan{
		Table:    LinuxTable,
		Ruleset:  linuxRuleset(iface, cidrs, ports),
		Hooks:    []string{"input"},
		Steps:    []Step{{Kind: "LOAD_TABLE", Target: LinuxTable, Comment: "Load the MRSN-owned table. No other table, chain or rule is read, changed or removed."}},
		Rollback: []Step{{Kind: "DELETE_TABLE", Target: LinuxTable, Comment: "Delete the MRSN-owned table; it is the only thing this plan changed."}},
	}
}

func windowsPlan(iface string, cidrs OverlayCIDRs, ports []PortProtocol, ids []string) *WindowsPlan {
	w := &WindowsPlan{RuleGroup: WindowsRuleGroup, Steps: []Step{{Kind: "ADD_RULES", Target: WindowsRuleGroup, Comment: "Add the overlay-scoped allow rules in the MRSN rule group; they open nothing to the public network."}}}
	for _, p := range ports {
		w.AllowRules = append(w.AllowRules, Rule{Name: fmt.Sprintf("management-%s-%d-overlay", p.Protocol, p.Port), Direction: "IN", Action: "ALLOW", Interface: iface,
			SourceCIDRs: append(append([]string{}, cidrs.IPv4...), cidrs.IPv6...), Protocol: p.Protocol, Port: p.Port,
			Comment: "Management port reachable through the overlay only"})
	}
	for _, id := range ids {
		w.Steps = append(w.Steps, Step{Kind: "DISABLE_RULE", Target: id, Comment: "Disable exactly this inventoried public management rule; its definition is not rewritten."})
		w.Rollback = append(w.Rollback, Step{Kind: "RE_ENABLE_RULE", Target: id, Comment: "Restore the exact pre-existing public management rule."})
	}
	// Restore the public path first: if rollback stops halfway, the emergency access is back.
	w.Rollback = append(w.Rollback, Step{Kind: "REMOVE_RULES", Target: WindowsRuleGroup, Comment: "Remove only the MRSN rule group."})
	w.DisableRuleIDs = ids
	return w
}

func unique(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := in[:1]
	for _, v := range in[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}
