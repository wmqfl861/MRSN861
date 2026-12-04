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

	"github.com/wmqfl861/MRSN861/internal/strictjson"
)

type Platform string

const (
	LinuxNFT        Platform = "LINUX_NFTABLES"
	WindowsFirewall Platform = "WINDOWS_DEFENDER_FIREWALL"
)

const (
	// LinuxTable is the only firewall object the Linux plan adds or removes.
	LinuxTable = "inet mrsn_guard"
	// WindowsRuleGroup is the fixed group for the rules the Windows plan creates.
	WindowsRuleGroup = "MRSN Managed Rules"
	// VerificationMaxAge is how long a Verification stays valid before a plan is built.
	VerificationMaxAge = 24 * time.Hour
)

// PortPath classifies how traffic for a management port reaches the service.
type PortPath string

const (
	PathInput   PortPath = "INPUT"   // Local delivery on the inventoried host and port.
	PathForward PortPath = "FORWARD" // Forwarded traffic; not supported by the planner.
)

type PortProtocol struct {
	Protocol string   `json:"protocol"`
	Port     uint16   `json:"port"`
	Path     PortPath `json:"path"`
}

// Verification records who checked a precondition, when, and where the evidence is.
// Required checks must be dated no more than VerificationMaxAge before Options.Now,
// and never after it.
type Verification struct {
	VerifiedAt time.Time `json:"verified_at"`
	Operator   string    `json:"operator"`
	Evidence   string    `json:"evidence"`
}

const (
	ManagedObjectAbsent  = "ABSENT"
	ManagedObjectPresent = "PRESENT"
)

// ManagedObjectObservation identifies the fixed table/group whose existence was
// checked. Only an explicit, verified absence allows a create-only plan.
type ManagedObjectObservation struct {
	Target string `json:"target"`
	State  string `json:"state"`
	Verification
}

// PublicManagementRule is an inventory snapshot of one Windows inbound public
// allow rule. Name is its exact Windows rule Name, not its DisplayName. A nil
// Enabled means its original state is unknown, not that it was disabled.
type PublicManagementRule struct {
	Name    string `json:"name"`
	Enabled *bool  `json:"enabled"`
}

// Host is the inventoried input for one host. Windows requires the stateful rule
// snapshot and rejects legacy IDs without state. Neither input is used on Linux.
type Host struct {
	ID                              string                   `json:"id"`
	Platform                        Platform                 `json:"platform"`
	OverlayInterface                string                   `json:"overlay_interface"`
	OverlayCIDRs                    []string                 `json:"overlay_cidrs"`
	ManagementPorts                 []PortProtocol           `json:"management_ports"`
	ManagedObject                   ManagedObjectObservation `json:"managed_object"`
	ExistingPublicManagementRules   []PublicManagementRule   `json:"existing_public_management_rules,omitempty"`
	ExistingPublicManagementRuleIDs []string                 `json:"existing_public_management_rule_ids,omitempty"` // Legacy, never used for changes.
	OverlayConnectivityVerified     Verification             `json:"overlay_connectivity_verified"`
	ConsoleRecoveryVerified         Verification             `json:"console_recovery_verified"`
}

// UnmarshalJSON decodes a fresh inventory so omitted fields cannot inherit prior
// observations. It rejects duplicate keys that would make a path or state ambiguous.
func (h *Host) UnmarshalJSON(data []byte) error {
	type wireHost Host
	var next wireHost
	if err := strictjson.Decode(data, &next); err != nil {
		return err
	}
	*h = Host(next)
	return nil
}

type Options struct {
	// RollbackAfter is a whole-second duration from 2 to 30 minutes. Only nil
	// (omitted) selects the five-minute default; an explicit zero is invalid.
	RollbackAfter *time.Duration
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

// LinuxPlan describes creating one MRSN-owned nftables table and changing nothing
// else. Hooks contains only input; forwarded or ambiguous paths are refused.
type LinuxPlan struct {
	Table    string   `json:"table"`
	Ruleset  string   `json:"ruleset"`
	Hooks    []string `json:"hooks"`
	Steps    []Step   `json:"steps"`
	Rollback []Step   `json:"rollback"`
}

// WindowsPlan describes overlay-scoped allow rules and changes to the enabled
// subset of the inventoried public management rules. The recorded snapshot is
// plan-time evidence, not proof of live rule identity or state.
type WindowsPlan struct {
	RuleGroup                     string                 `json:"rule_group"`
	AllowRules                    []Rule                 `json:"allow_rules"`
	ExistingPublicManagementRules []PublicManagementRule `json:"existing_public_management_rules"`
	DisableRuleIDs                []string               `json:"disable_rule_ids"`
	Steps                         []Step                 `json:"steps"`
	Rollback                      []Step                 `json:"rollback"`
}

// Plan is the reviewable output. Exactly one of Linux and Windows is set, matching Platform.
type Plan struct {
	HostID                 string                   `json:"host_id"`
	Platform               Platform                 `json:"platform"`
	Stage                  string                   `json:"stage"`
	ManagedObject          ManagedObjectObservation `json:"managed_object"`
	OverlayInterface       string                   `json:"overlay_interface"`
	OverlayCIDRs           OverlayCIDRs             `json:"overlay_cidrs"`
	ManagementPorts        []PortProtocol           `json:"management_ports"`
	EvaluatedAt            time.Time                `json:"evaluated_at"`
	Verified               Verifications            `json:"verified"`
	Linux                  *LinuxPlan               `json:"linux"`
	Windows                *WindowsPlan             `json:"windows"`
	RollbackAfter          RollbackWindow           `json:"rollback_after"`
	RequiresManualApproval bool                     `json:"requires_manual_approval"`
	ApplyEnabled           bool                     `json:"apply_enabled"`
	Warnings               []string                 `json:"warnings"`
}

// UnmarshalJSON requires a rollback window and refuses an apply-enabled plan.
// Reading a plan is not a substitute for constructing and revalidating it.
func (p *Plan) UnmarshalJSON(data []byte) error {
	type wirePlan Plan
	var next wirePlan
	if err := json.Unmarshal(data, &next); err != nil {
		return err
	}
	if next.RollbackAfter == 0 {
		return fmt.Errorf("rollback_after is required in a serialized plan")
	}
	if next.ApplyEnabled {
		return fmt.Errorf("apply_enabled must be false in a serialized plan")
	}
	*p = Plan(next)
	return nil
}

// RollbackWindow is a duration from 2 to 30 minutes in whole seconds, serialized
// as a duration string such as "5m0s".
type RollbackWindow time.Duration

func (w RollbackWindow) Duration() time.Duration { return time.Duration(w) }

func (w RollbackWindow) MarshalJSON() ([]byte, error) {
	if err := validateRollbackWindow(w.Duration()); err != nil {
		return nil, err
	}
	return json.Marshal(w.Duration().String())
}

func (w *RollbackWindow) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("rollback window must be a duration string such as \"5m0s\": %w", err)
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("rollback window must be a duration string such as \"5m0s\": %w", err)
	}
	if err := validateRollbackWindow(d); err != nil {
		return err
	}
	*w = RollbackWindow(d)
	return nil
}

// BuildMigrationPlan creates a reviewable plan for moving SSH/RDP management access
// behind the overlay. It executes nothing, and ApplyEnabled is always false.
//
// Only local input paths are supported. Linux describes a new dedicated nftables
// table, without changing any existing rule. Windows describes scoped allow rules
// and disabling the known enabled public allow rules, not rewriting their definitions.
// Rollback describes prospective targets only; a future executor must revalidate
// the inventory and undo only changes it can prove that it made.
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
	window := 5 * time.Minute
	if o.RollbackAfter != nil {
		window = *o.RollbackAfter
	}
	if err := validateRollbackWindow(window); err != nil {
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
	managedTarget := LinuxTable
	if h.Platform == WindowsFirewall {
		managedTarget = WindowsRuleGroup
	}
	if err := h.ManagedObject.check(managedTarget, o.Now); err != nil {
		return Plan{}, err
	}

	p := Plan{HostID: h.ID, Platform: h.Platform, Stage: "STAGED_MIGRATION_PLAN_ONLY", OverlayInterface: h.OverlayInterface, OverlayCIDRs: cidrs, ManagementPorts: ports,
		ManagedObject: h.ManagedObject, EvaluatedAt: o.Now,
		Verified:      Verifications{OverlayConnectivity: h.OverlayConnectivityVerified, ConsoleRecovery: h.ConsoleRecoveryVerified},
		RollbackAfter: RollbackWindow(window), RequiresManualApproval: true,
		Warnings: []string{
			"This is a declarative plan only. Nothing is executed and no command is generated; apply_enabled stays false until a separate transaction engine exists.",
			"Any future apply requires manual approval, live revalidation of the inventory and managed object absence, and an independent rollback timer (systemd timer on Linux, Task Scheduler on Windows) armed for rollback_after before the first change.",
			"Rollback entries are prospective. Undo only changes this transaction can prove it made; never delete or restore an object based on a name alone.",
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
			"Only the input hook is filtered. Revalidate that each management port reaches local INPUT on the declared protocol and port for both address families; a forwarded path (such as Docker bridge publishing through DNAT), port remapping, or an uncertain path is not covered.",
			"The generated ruleset has not been executed on nftables; the historical review fixture is only a static comparison for this planner.",
		)
		if len(h.ExistingPublicManagementRules) > 0 || len(h.ExistingPublicManagementRuleIDs) > 0 {
			p.Warnings = append(p.Warnings, "existing_public_management_rules and legacy rule IDs are not used on Linux: this plan never disables or changes other firewall rules.")
		}
	case WindowsFirewall:
		if len(h.ExistingPublicManagementRuleIDs) > 0 {
			return Plan{}, fmt.Errorf("legacy existing_public_management_rule_ids are not accepted on Windows; use existing_public_management_rules with original enabled state")
		}
		rules, err := normalizePublicManagementRules(h.ExistingPublicManagementRules, ports)
		if err != nil {
			return Plan{}, err
		}
		p.Windows = windowsPlan(h.OverlayInterface, cidrs, ports, rules)
		p.Warnings = append(p.Warnings,
			"Windows Defender Firewall: block rules take precedence over allow rules. Whether the public path closes depends on confirming that the snapshot includes every applicable public allow rule and that the changes do not affect unrelated access.",
			"A future executor must confirm Defender Firewall is active, inbound is blocked by default on every profile, and no explicit block rule cuts the overlay path. It must also revalidate the Windows policy store, each rule's exact identity, scope and enabled state, and all planned rule names before making any changes.",
			"This model has not been executed on Windows.",
		)
	}
	return p, nil
}

func (o ManagedObjectObservation) check(target string, now time.Time) error {
	if o.Target != target {
		return fmt.Errorf("refuse migration plan: managed object observation must name %q, got %q", target, o.Target)
	}
	switch o.State {
	case ManagedObjectAbsent:
		return o.Verification.check(fmt.Sprintf("absence of managed object %q", target), now)
	case ManagedObjectPresent:
		return fmt.Errorf("refuse migration plan: managed object %q is already present; will not replace or remove it", target)
	default:
		return fmt.Errorf("refuse migration plan: managed object %q must be observed ABSENT; got state %q", target, o.State)
	}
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
	seen := make(map[netip.Prefix]struct{}, len(raw))
	prefixes := make([]netip.Prefix, 0, len(raw))
	for _, r := range raw {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return OverlayCIDRs{}, fmt.Errorf("invalid overlay CIDR %q", r)
		}
		if p.Addr().Is4In6() {
			return OverlayCIDRs{}, fmt.Errorf("overlay CIDR %q is an IPv4-mapped IPv6 prefix; give the IPv4 prefix instead", r)
		}
		p = p.Masked()
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		prefixes = append(prefixes, p)
		if p.Addr().Is4() {
			c.IPv4 = append(c.IPv4, p.String())
		} else {
			c.IPv6 = append(c.IPv6, p.String())
		}
	}
	// Distinct, masked CIDRs intersect only when one contains the other. Check
	// each prefix's proper ancestors so validation is bounded per prefix.
	for _, p := range prefixes {
		for bits := p.Bits() - 1; bits >= 0; bits-- {
			parent := netip.PrefixFrom(p.Addr(), bits).Masked()
			if _, ok := seen[parent]; ok {
				return OverlayCIDRs{}, fmt.Errorf("overlay CIDRs %s and %s overlap", parent, p)
			}
		}
	}
	if len(c.IPv4) == 0 || len(c.IPv6) == 0 {
		return OverlayCIDRs{}, fmt.Errorf("overlay CIDRs must include both an IPv4 and an IPv6 prefix (dual-stack overlay is required)")
	}
	sort.Strings(c.IPv4)
	sort.Strings(c.IPv6)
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
		p := ports[i]
		switch p.Path {
		case PathInput:
		case PathForward:
			return nil, fmt.Errorf("management port %s/%d: FORWARD path is not supported; only INPUT is planned", p.Protocol, p.Port)
		default:
			return nil, fmt.Errorf("management port %s/%d: path must be explicitly INPUT, got %q", p.Protocol, p.Port, p.Path)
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

func normalizePublicManagementRules(in []PublicManagementRule, ports []PortProtocol) ([]PublicManagementRule, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("a nonempty public management rule snapshot with exact Names and original enabled state is required on Windows")
	}
	planned := make(map[string]bool, len(ports))
	for _, p := range ports {
		planned[overlayRuleName(p)] = true
	}
	rules := make([]PublicManagementRule, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, r := range in {
		if !validRuleName(r.Name) {
			return nil, fmt.Errorf("invalid Windows rule Name %q: use a literal Name, not a pattern or display label", r.Name)
		}
		key := strings.ToLower(r.Name) // Names are restricted to ASCII.
		if seen[key] {
			return nil, fmt.Errorf("duplicate Windows rule Name (ignoring case): %q", r.Name)
		}
		if planned[key] {
			return nil, fmt.Errorf("existing Windows rule Name %q collides with a planned overlay rule", r.Name)
		}
		if r.Enabled == nil {
			return nil, fmt.Errorf("original enabled state is required for Windows rule %q", r.Name)
		}
		seen[key] = true
		enabled := *r.Enabled
		rules = append(rules, PublicManagementRule{Name: r.Name, Enabled: &enabled})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Name < rules[j].Name })
	return rules, nil
}

// Use a conservative literal subset, including Windows' brace-wrapped GUID Names.
// Do not trim, interpret wildcards, or translate display names to Names.
func validRuleName(name string) bool {
	if name == "" || strings.TrimSpace(name) != name {
		return false
	}
	for _, c := range name {
		if !asciiAlnum(c) && !strings.ContainsRune("-_.{} ", c) {
			return false
		}
	}
	return true
}

func asciiAlnum(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func validateRollbackWindow(d time.Duration) error {
	if d < 2*time.Minute || d > 30*time.Minute {
		return fmt.Errorf("rollback window must be between 2 and 30 minutes inclusive")
	}
	if d%time.Second != 0 {
		return fmt.Errorf("rollback window must be a whole number of seconds")
	}
	return nil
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
			if !asciiAlnum(c) && !(i > 0 && (c == '.' || c == '_' || c == '-')) {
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
		Steps:    []Step{{Kind: "LOAD_TABLE", Target: LinuxTable, Comment: "Create the dedicated table only if it is still absent; never merge into an existing table."}},
		Rollback: []Step{{Kind: "DELETE_TABLE", Target: LinuxTable, Comment: "Delete only the table created by this transaction, after confirming it is still the same table and has no unrelated changes."}},
	}
}

func overlayRuleName(p PortProtocol) string {
	return fmt.Sprintf("management-%s-%d-overlay", p.Protocol, p.Port)
}

func windowsPlan(iface string, cidrs OverlayCIDRs, ports []PortProtocol, rules []PublicManagementRule) *WindowsPlan {
	w := &WindowsPlan{
		RuleGroup:                     WindowsRuleGroup,
		ExistingPublicManagementRules: rules,
		DisableRuleIDs:                []string{},
		Steps:                         []Step{{Kind: "ADD_RULES", Target: WindowsRuleGroup, Comment: "Create only the listed overlay-scoped allow rules, after confirming the group and Names are still unused."}},
	}
	for _, p := range ports {
		w.AllowRules = append(w.AllowRules, Rule{Name: overlayRuleName(p), Direction: "IN", Action: "ALLOW", Interface: iface,
			SourceCIDRs: append(append([]string{}, cidrs.IPv4...), cidrs.IPv6...), Protocol: p.Protocol, Port: p.Port,
			Comment: "Allow local management traffic on the inventoried overlay interface and CIDRs"})
	}
	for _, r := range rules {
		if !*r.Enabled {
			continue
		}
		w.DisableRuleIDs = append(w.DisableRuleIDs, r.Name)
		w.Steps = append(w.Steps, Step{Kind: "DISABLE_RULE", Target: r.Name, Comment: "Disable only this exact rule if it still matches the inventoried identity, scope and enabled state."})
		w.Rollback = append(w.Rollback, Step{Kind: "RE_ENABLE_RULE", Target: r.Name, Comment: "Re-enable only if this transaction disabled this originally enabled rule and its identity and expected state still match."})
	}
	// Restore changed public rules before removing any new overlay access.
	for _, r := range w.AllowRules {
		w.Rollback = append(w.Rollback, Step{Kind: "REMOVE_RULE", Target: r.Name, Comment: "Remove only this overlay rule if the same rule was created by this transaction; never remove the entire group."})
	}
	return w
}
