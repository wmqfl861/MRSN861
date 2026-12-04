package policy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

type Scope struct {
	Kind string `json:"kind"`
	ID   string `json:"id,omitempty"`
}
type Matcher struct {
	Kind     string `json:"kind"`
	Value    string `json:"value,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Port     uint16 `json:"port,omitempty"`
}
type Action struct {
	Kind    string `json:"kind"`
	Gateway string `json:"gateway,omitempty"`
}
type Rule struct {
	ID     string  `json:"id"`
	Effect string  `json:"effect"`
	Scope  Scope   `json:"scope"`
	Match  Matcher `json:"match"`
	Action Action  `json:"action"`
}
type Policy struct {
	Version          int      `json:"version"`
	Default          Action   `json:"default"`
	ApprovedGateways []string `json:"approved_gateways,omitempty"`
	Rules            []Rule   `json:"rules"`
}
type Context struct {
	DeviceID string   `json:"device_id"`
	Region   string   `json:"region"`
	Groups   []string `json:"groups,omitempty"`
}
type Destination struct {
	Domain   string `json:"domain,omitempty"`
	IP       string `json:"ip,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Port     uint16 `json:"port,omitempty"`
}
type Decision struct {
	Action    Action   `json:"action"`
	RuleIDs   []string `json:"rule_ids,omitempty"`
	Reason    string   `json:"reason"`
	ScopeKind string   `json:"scope_kind,omitempty"`
}
type compiledRule struct {
	Rule
	rank, specificity int
	prefix            netip.Prefix
}
type Compiled struct {
	policy Policy
	rules  []compiledRule
}

func Compile(p Policy) (*Compiled, error) {
	if p.Version != 1 {
		return nil, fmt.Errorf("unsupported policy version %d", p.Version)
	}
	gateways := map[string]bool{}
	for _, id := range p.ApprovedGateways {
		if strings.TrimSpace(id) == "" || gateways[id] {
			return nil, fmt.Errorf("invalid or duplicate gateway %q", id)
		}
		gateways[id] = true
	}
	if p.Default.Kind == "egress" {
		return nil, fmt.Errorf("default egress is forbidden; use an explicit approved rule")
	}
	if err := validateAction(p.Default, gateways); err != nil {
		return nil, fmt.Errorf("default action: %w", err)
	}
	out := &Compiled{policy: p}
	seen := map[string]bool{}
	for _, r := range p.Rules {
		if strings.TrimSpace(r.ID) == "" || seen[r.ID] {
			return nil, fmt.Errorf("empty or duplicate rule ID %q", r.ID)
		}
		seen[r.ID] = true
		if r.Effect != "allow" && r.Effect != "deny" {
			return nil, fmt.Errorf("rule %s: effect must be allow or deny", r.ID)
		}
		rank, err := scopeRank(r.Scope)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		if r.Effect == "deny" {
			if r.Action.Kind != "" && (r.Action.Kind != "deny" || r.Action.Gateway != "") {
				return nil, fmt.Errorf("rule %s: deny effect cannot have routing action", r.ID)
			}
			r.Action = Action{Kind: "deny"}
		} else {
			if r.Action.Kind == "deny" {
				return nil, fmt.Errorf("rule %s: allow effect cannot use deny action", r.ID)
			}
			if err := validateAction(r.Action, gateways); err != nil {
				return nil, fmt.Errorf("rule %s: %w", r.ID, err)
			}
		}
		spec, prefix, err := compileMatcher(&r.Match)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		if r.Match.Protocol != "" {
			r.Match.Protocol = strings.ToLower(r.Match.Protocol)
			if r.Match.Protocol != "tcp" && r.Match.Protocol != "udp" {
				return nil, fmt.Errorf("rule %s: protocol must be tcp or udp", r.ID)
			}
		}
		out.rules = append(out.rules, compiledRule{Rule: r, rank: rank, specificity: spec, prefix: prefix})
	}
	return out, nil
}

func validateAction(a Action, approved map[string]bool) error {
	switch a.Kind {
	case "direct", "deny":
		if a.Gateway != "" {
			return fmt.Errorf("%s action must not specify gateway", a.Kind)
		}
	case "egress":
		if a.Gateway == "" || !approved[a.Gateway] {
			return fmt.Errorf("egress gateway %q is not approved", a.Gateway)
		}
	default:
		return fmt.Errorf("action must be direct, egress or deny")
	}
	return nil
}
func scopeRank(s Scope) (int, error) {
	switch s.Kind {
	case "global":
		if s.ID != "" {
			return 0, fmt.Errorf("global scope must not have ID")
		}
		return 1, nil
	case "region", "group", "device":
		if s.ID == "" {
			return 0, fmt.Errorf("%s scope requires ID", s.Kind)
		}
		switch s.Kind {
		case "region":
			return 2, nil
		case "group":
			return 3, nil
		default:
			return 4, nil
		}
	default:
		return 0, fmt.Errorf("invalid scope %q", s.Kind)
	}
}
func normalizeDomain(v string) (string, error) {
	v = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(v)), ".")
	if v == "" || len(v) > 253 || strings.ContainsAny(v, " /:\t\n") {
		return "", fmt.Errorf("invalid domain %q", v)
	}
	for _, label := range strings.Split(v, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid DNS label in %q", v)
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') && ch != '-' {
				return "", fmt.Errorf("domain %q must use ASCII labels (IDNs as punycode)", v)
			}
		}
	}
	return v, nil
}
func compileMatcher(m *Matcher) (int, netip.Prefix, error) {
	switch m.Kind {
	case "any":
		if m.Value != "" {
			return 0, netip.Prefix{}, fmt.Errorf("any matcher must not have value")
		}
		return 0, netip.Prefix{}, nil
	case "domain_exact":
		v, e := normalizeDomain(m.Value)
		if e != nil {
			return 0, netip.Prefix{}, e
		}
		m.Value = v
		return 10000 + len(v), netip.Prefix{}, nil
	case "domain_suffix":
		v := strings.TrimPrefix(m.Value, "*.")
		v, e := normalizeDomain(v)
		if e != nil {
			return 0, netip.Prefix{}, e
		}
		m.Value = "*." + v
		return 5000 + len(v), netip.Prefix{}, nil
	case "cidr":
		p, e := netip.ParsePrefix(m.Value)
		if e != nil {
			return 0, netip.Prefix{}, fmt.Errorf("invalid CIDR %q", m.Value)
		}
		p = p.Masked()
		m.Value = p.String()
		return 1000 + p.Bits(), p, nil
	default:
		return 0, netip.Prefix{}, fmt.Errorf("unsupported matcher %q", m.Kind)
	}
}
func (c *Compiled) Evaluate(ctx Context, d Destination) (Decision, error) {
	var found []compiledRule
	for _, r := range c.rules {
		if !scopeMatches(r.Scope, ctx) {
			continue
		}
		ok, err := matches(r, d)
		if err != nil {
			return Decision{}, err
		}
		if ok {
			found = append(found, r)
		}
	}
	for _, r := range found {
		if r.Effect == "deny" {
			return Decision{Action: Action{Kind: "deny"}, RuleIDs: []string{r.ID}, Reason: "security deny rule", ScopeKind: r.Scope.Kind}, nil
		}
	}
	if len(found) == 0 {
		return Decision{Action: c.policy.Default, Reason: "policy default"}, nil
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].rank != found[j].rank {
			return found[i].rank > found[j].rank
		}
		if found[i].specificity != found[j].specificity {
			return found[i].specificity > found[j].specificity
		}
		return found[i].ID < found[j].ID
	})
	best := found[0]
	ids := []string{best.ID}
	for _, r := range found[1:] {
		if r.rank != best.rank || r.specificity != best.specificity {
			break
		}
		ids = append(ids, r.ID)
		if r.Action != best.Action {
			return Decision{}, fmt.Errorf("policy conflict: equal-precedence rules %s have different actions", strings.Join(ids, ", "))
		}
	}
	sort.Strings(ids)
	return Decision{Action: best.Action, RuleIDs: ids, Reason: "highest matching scope, then most specific destination", ScopeKind: best.Scope.Kind}, nil
}
func scopeMatches(s Scope, c Context) bool {
	switch s.Kind {
	case "global":
		return true
	case "region":
		return strings.EqualFold(s.ID, c.Region)
	case "device":
		return s.ID == c.DeviceID
	case "group":
		for _, g := range c.Groups {
			if g == s.ID {
				return true
			}
		}
	}
	return false
}
func matches(r compiledRule, d Destination) (bool, error) {
	if r.Match.Protocol != "" && !strings.EqualFold(r.Match.Protocol, d.Protocol) {
		return false, nil
	}
	if r.Match.Port != 0 && r.Match.Port != d.Port {
		return false, nil
	}
	switch r.Match.Kind {
	case "any":
		return true, nil
	case "domain_exact":
		if d.Domain == "" {
			return false, nil
		}
		v, e := normalizeDomain(d.Domain)
		if e != nil {
			return false, e
		}
		return v == r.Match.Value, nil
	case "domain_suffix":
		if d.Domain == "" {
			return false, nil
		}
		v, e := normalizeDomain(d.Domain)
		if e != nil {
			return false, e
		}
		suffix := strings.TrimPrefix(r.Match.Value, "*.")
		return v != suffix && strings.HasSuffix(v, "."+suffix), nil
	case "cidr":
		if d.IP == "" {
			return false, nil
		}
		ip, e := netip.ParseAddr(d.IP)
		if e != nil {
			return false, fmt.Errorf("invalid destination IP %q", d.IP)
		}
		return r.prefix.Contains(ip), nil
	}
	return false, nil
}
