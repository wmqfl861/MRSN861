package firewall

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

type Platform string

const (
	LinuxNFT        Platform = "LINUX_NFTABLES"
	WindowsFirewall Platform = "WINDOWS_DEFENDER_FIREWALL"
)

type PortProtocol struct {
	Protocol string `json:"protocol"`
	Port     uint16 `json:"port"`
}
type Host struct {
	ID                              string         `json:"id"`
	Platform                        Platform       `json:"platform"`
	OverlayInterface                string         `json:"overlay_interface"`
	OverlayCIDRs                    []string       `json:"overlay_cidrs"`
	ManagementPorts                 []PortProtocol `json:"management_ports"`
	ExistingPublicManagementRuleIDs []string       `json:"existing_public_management_rule_ids"`
	OverlayConnectivityVerified     bool           `json:"overlay_connectivity_verified"`
	ConsoleRecoveryVerified         bool           `json:"console_recovery_verified"`
}
type Rule struct {
	Name        string   `json:"name"`
	Direction   string   `json:"direction"`
	Action      string   `json:"action"`
	Interface   string   `json:"interface,omitempty"`
	SourceCIDRs []string `json:"source_cidrs,omitempty"`
	Protocol    string   `json:"protocol,omitempty"`
	Port        uint16   `json:"port,omitempty"`
	Comment     string   `json:"comment"`
}
type RollbackAction struct {
	Kind    string `json:"kind"`
	Target  string `json:"target"`
	Comment string `json:"comment"`
}
type Plan struct {
	HostID                 string           `json:"host_id"`
	Platform               Platform         `json:"platform"`
	Stage                  string           `json:"stage"`
	FirewallObject         string           `json:"firewall_object"`
	AddRules               []Rule           `json:"add_rules"`
	DisableExistingRuleIDs []string         `json:"disable_existing_rule_ids"`
	RollbackActions        []RollbackAction `json:"rollback_actions"`
	RollbackAfter          time.Duration    `json:"rollback_after"`
	RequiresManualApproval bool             `json:"requires_manual_approval"`
	ApplyEnabled           bool             `json:"apply_enabled"`
	Warnings               []string         `json:"warnings"`
}
type Options struct{ RollbackAfter time.Duration }

// BuildMigrationPlan creates a reviewable overlay-management migration plan only.
// It does not emit shell commands, change host firewall state, or close any port.
func BuildMigrationPlan(h Host, o Options) (Plan, error) {
	if strings.TrimSpace(h.ID) == "" || strings.TrimSpace(h.OverlayInterface) == "" {
		return Plan{}, fmt.Errorf("host ID and overlay interface are required")
	}
	if h.Platform != LinuxNFT && h.Platform != WindowsFirewall {
		return Plan{}, fmt.Errorf("unsupported platform %q", h.Platform)
	}
	if !h.OverlayConnectivityVerified {
		return Plan{}, fmt.Errorf("refuse migration plan: overlay connectivity has not been verified")
	}
	if !h.ConsoleRecoveryVerified {
		return Plan{}, fmt.Errorf("refuse migration plan: out-of-band console recovery has not been verified")
	}
	if len(h.OverlayCIDRs) == 0 || len(h.ManagementPorts) == 0 || len(h.ExistingPublicManagementRuleIDs) == 0 {
		return Plan{}, fmt.Errorf("overlay CIDRs, management ports and exact existing public rule IDs are required")
	}
	if o.RollbackAfter == 0 {
		o.RollbackAfter = 5 * time.Minute
	}
	if o.RollbackAfter < 2*time.Minute || o.RollbackAfter > 30*time.Minute {
		return Plan{}, fmt.Errorf("rollback must be between 2 and 30 minutes")
	}
	cidrs := make([]string, 0, len(h.OverlayCIDRs))
	for _, raw := range h.OverlayCIDRs {
		p, e := netip.ParsePrefix(raw)
		if e != nil {
			return Plan{}, fmt.Errorf("invalid overlay CIDR %q", raw)
		}
		cidrs = append(cidrs, p.Masked().String())
	}
	sort.Strings(cidrs)
	cidrs = unique(cidrs)
	ports := append([]PortProtocol(nil), h.ManagementPorts...)
	for i := range ports {
		ports[i].Protocol = strings.ToLower(ports[i].Protocol)
		if ports[i].Protocol != "tcp" && ports[i].Protocol != "udp" {
			return Plan{}, fmt.Errorf("management protocol must be tcp or udp")
		}
		if ports[i].Port == 0 {
			return Plan{}, fmt.Errorf("management port must be nonzero")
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
			return Plan{}, fmt.Errorf("duplicate management port")
		}
	}
	ids := make([]string, 0, len(h.ExistingPublicManagementRuleIDs))
	seen := map[string]bool{}
	for _, id := range h.ExistingPublicManagementRuleIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return Plan{}, fmt.Errorf("empty or duplicate existing firewall rule ID")
		}
		seen[id] = true
		ids = append(ids, id)
	}
	sort.Strings(ids)
	object := "MRSN"
	if h.Platform == LinuxNFT {
		object = "inet mrsn_guard"
	} else {
		object = "MRSN Managed Rules"
	}
	rules := []Rule{{Name: "allow-overlay-management", Direction: "IN", Action: "ALLOW", Interface: h.OverlayInterface, SourceCIDRs: cidrs, Comment: "Allow management over the authenticated overlay; application/service ACL remains separate"}}
	for _, p := range ports {
		rules = append(rules, Rule{Name: fmt.Sprintf("management-%s-%d-overlay", p.Protocol, p.Port), Direction: "IN", Action: "ALLOW", Interface: h.OverlayInterface, SourceCIDRs: cidrs, Protocol: p.Protocol, Port: p.Port, Comment: "Management port reachable through overlay only"})
	}
	rollback := []RollbackAction{{Kind: "REMOVE_ADDED_RULE", Target: object, Comment: "Remove only the MRSN-owned overlay rules added by this transaction"}}
	for _, id := range ids {
		rollback = append(rollback, RollbackAction{Kind: "RE_ENABLE_EXISTING_RULE", Target: id, Comment: "Restore the exact pre-existing public management rule"})
	}
	return Plan{HostID: h.ID, Platform: h.Platform, Stage: "STAGED_MIGRATION_PLAN_ONLY", FirewallObject: object, AddRules: rules, DisableExistingRuleIDs: ids, RollbackActions: rollback, RollbackAfter: o.RollbackAfter, RequiresManualApproval: true, ApplyEnabled: false, Warnings: []string{
		"This is a declarative plan only; no firewall commands are generated or executed.",
		"Only exact pre-inventoried public management rule IDs may be disabled; no global firewall flush or default-policy replacement is allowed.",
		"Apply requires a separate transaction engine and independent systemd timer/Windows Task Scheduler rollback.",
		"Keep the provider console session open during canary rollout.",
		"Verify both IPv4 and IPv6 overlay login before disabling any existing public management rule.",
		"Do not infer service authorization from overlay reachability; NetBird/MRSN ACLs remain mandatory.",
	}}, nil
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
