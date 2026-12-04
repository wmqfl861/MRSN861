package policy

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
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
	Kind          string `json:"kind"`
	Gateway       string `json:"gateway,omitempty"`
	BackupGateway string `json:"backup_gateway,omitempty"`
	FailureMode   string `json:"failure_mode,omitempty"`
	IPv6Mode      string `json:"ipv6_mode,omitempty"`
}
type Rule struct {
	ID            string  `json:"id"`
	Effect        string  `json:"effect"`
	Scope         Scope   `json:"scope"`
	Match         Matcher `json:"match"`
	Action        Action  `json:"action"`
	ComplianceRef string  `json:"compliance_ref,omitempty"`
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

// Destination can carry a DNS name, an IP literal, or both. IP literals belong only in IP.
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
	// DestinationSet is the destination set the rule matched by. It is the tag the egress
	// selector needs for the gateway. It is empty for a rule with explicit matchers and for the
	// policy default.
	DestinationSet string `json:"destination_set,omitempty"`
}

// Inventory is the owner-maintained inventory and the only source of known scope IDs, of the
// membership of every device and of approved egress gateways. Regions holds region codes
// (CN-MAINLAND, HK, ...), not policy classes.
type Inventory struct {
	Regions        []string
	Groups         []string
	Devices        []string
	EgressGateways []string

	// Memberships records, for every device, its region code and its groups. It is required:
	// without it a context could claim any region or group for a device, and a conflict between
	// two groups of one device would stay unnoticed until evaluation.
	Memberships map[string]Membership

	// DestinationSets maps the ID of every destination set to its matchers and to the owner's
	// confirmation of its destinations. A rule matches a set by its ID.
	DestinationSets map[string]DestinationSet

	// EgressAuthorizations[source][gateway] is true when the owner authorized source to use
	// gateway. The EGRESS role of the gateway and this grant are two separate approvals. An
	// absent or nil map authorizes nobody.
	EgressAuthorizations map[string]map[string]bool

	// GatewayDestinationSets[gateway] lists the destination sets the gateway forwards to. The
	// gateway forwards nothing else.
	GatewayDestinationSets map[string][]string

	// Version identifies the content of the inventory. The strict compile keeps it, so that a
	// decision can later be bound to the same version of the inventory. An inventory built by
	// hand has none, and nothing can be bound to a policy compiled against it.
	Version string
}

// Membership is where a device is: its region code and the groups it belongs to.
type Membership struct {
	Region string
	Groups []string
}

// Clone returns a copy that shares no slice or map with the inventory.
func (inv *Inventory) Clone() *Inventory {
	if inv == nil {
		return nil
	}
	out := *inv
	out.Regions = slices.Clone(inv.Regions)
	out.Groups = slices.Clone(inv.Groups)
	out.Devices = slices.Clone(inv.Devices)
	out.EgressGateways = slices.Clone(inv.EgressGateways)
	out.Memberships = make(map[string]Membership, len(inv.Memberships))
	for id, m := range inv.Memberships {
		m.Groups = slices.Clone(m.Groups)
		out.Memberships[id] = m
	}
	out.DestinationSets = make(map[string]DestinationSet, len(inv.DestinationSets))
	for id, set := range inv.DestinationSets {
		set.Matchers = slices.Clone(set.Matchers)
		out.DestinationSets[id] = set
	}
	out.EgressAuthorizations = make(map[string]map[string]bool, len(inv.EgressAuthorizations))
	for source, gateways := range inv.EgressAuthorizations {
		out.EgressAuthorizations[source] = maps.Clone(gateways)
	}
	out.GatewayDestinationSets = make(map[string][]string, len(inv.GatewayDestinationSets))
	for gateway, sets := range inv.GatewayDestinationSets {
		out.GatewayDestinationSets[gateway] = slices.Clone(sets)
	}
	return &out
}

type compiledRule struct {
	Rule
	rank, specificity int
	prefix            netip.Prefix
	set               string // the destination set the rule matched by, or ""
}

// Compiled is a policy in the form Evaluate reads. A strict compile also keeps the inventory it
// was compiled against, as a private copy, and checks every context against it. It keeps the
// version of that inventory as well.
type Compiled struct {
	policy           Policy
	rules            []compiledRule
	usesL4           bool
	inventory        *Inventory // nil for the permissive compile
	inventoryVersion string     // "" for the permissive compile and for an inventory without a version
}

// InventoryVersion is the version of the inventory the policy was compiled against, or "" for a
// permissive compile or for an inventory that has no version.
func (c *Compiled) InventoryVersion() string { return c.inventoryVersion }

// Compile is the permissive form: scope IDs are not checked, and a context is evaluated exactly
// as it is given. A rule that names a region, group or device no inventory knows compiles, and
// matches a context that claims the same ID. A destination set is defined by the inventory, so a
// rule that matches by set does not compile here.
func Compile(p Policy) (*Compiled, error) {
	return compile(p, nil)
}

// CompileWithInventory compiles strictly: every scope ID of every rule must be known to inv,
// and the approved egress gateways and the destination sets are those of inv.
//
// The result checks every context against the memberships of inv before it evaluates: an unknown
// device, region or group is an error, a context has to agree with the membership of its device,
// and it is completed from that membership. A caller therefore cannot skip the deny rules of a
// scope by leaving it out of the context.
func CompileWithInventory(p Policy, inv *Inventory) (*Compiled, error) {
	if inv == nil {
		return nil, fmt.Errorf("inventory is required")
	}
	return compile(p, inv)
}
func compile(p Policy, inv *Inventory) (*Compiled, error) {
	if p.Version != 1 {
		return nil, fmt.Errorf("unsupported policy version %d", p.Version)
	}
	gateways := map[string]bool{}
	if inv != nil {
		if err := inv.validate(); err != nil {
			return nil, err
		}
		// The inventory is the only source of approved egress gateways; the policy may list a subset.
		for _, id := range inv.EgressGateways {
			gateways[id] = true
		}
	}
	listed := map[string]bool{}
	for _, id := range p.ApprovedGateways {
		switch {
		case strings.TrimSpace(id) == "" || listed[id]:
			return nil, fmt.Errorf("invalid or duplicate gateway %q", id)
		case inv != nil && !gateways[id]:
			return nil, fmt.Errorf("approved gateway %q is not an egress gateway in the inventory", id)
		}
		listed[id] = true
		gateways[id] = true
	}
	if p.Default.Kind == "egress" {
		return nil, fmt.Errorf("default egress is forbidden; use an explicit approved rule")
	}
	if err := validateAction(&p.Default, gateways); err != nil {
		return nil, fmt.Errorf("default action: %w", err)
	}
	out := &Compiled{policy: p}
	seen := map[string]bool{}
	var uses []egressUse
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
		// A deny rule scoped to something that does not exist would compile, and would be absent
		// wherever the context does not claim that same ID.
		if inv != nil && !inv.knows(r.Scope) {
			return nil, fmt.Errorf("rule %s: %s scope ID %q is not in the inventory", r.ID, r.Scope.Kind, r.Scope.ID)
		}
		if r.Effect == "deny" {
			if r.Action != (Action{}) && r.Action != (Action{Kind: "deny"}) {
				return nil, fmt.Errorf("rule %s: deny effect cannot have routing action", r.ID)
			}
			r.Action = Action{Kind: "deny"}
		} else {
			if r.Action.Kind == "deny" {
				return nil, fmt.Errorf("rule %s: allow effect cannot use deny action", r.ID)
			}
			if err := validateAction(&r.Action, gateways); err != nil {
				return nil, fmt.Errorf("rule %s: %w", r.ID, err)
			}
			// ROUTING-AND-EGRESS.md §10: the owner confirms a destination before egress is enabled to it.
			// A rule that matches by destination set refers to that confirmation through the set.
			if r.Action.Kind == "egress" && r.Match.Kind != "set" && strings.TrimSpace(r.ComplianceRef) == "" {
				return nil, fmt.Errorf("rule %s: an egress rule needs compliance_ref, the owner's confirmation of the destination", r.ID)
			}
			if r.Action.Kind == "egress" {
				// Checked against the inventory once every rule has compiled.
				u := egressUse{id: r.ID, scope: r.Scope, gateway: r.Action.Gateway, backup: r.Action.BackupGateway}
				if r.Match.Kind == "set" {
					u.set = r.Match.Value
				}
				uses = append(uses, u)
			}
		}
		// A rule that matches by destination set becomes one compiled rule per matcher of the
		// set. Each takes the specificity of its matcher and the predicates of the rule.
		members, setID := []Matcher{r.Match}, ""
		if r.Match.Kind == "set" {
			set, err := destinationSet(r.Match.Value, inv)
			if err != nil {
				return nil, fmt.Errorf("rule %s: %w", r.ID, err)
			}
			members, setID = set.Matchers, r.Match.Value
		}
		for _, member := range members {
			m := member
			m.Protocol, m.Port = r.Match.Protocol, r.Match.Port
			spec, prefix, err := compileMatcher(&m)
			if err != nil {
				return nil, fmt.Errorf("rule %s: %w", r.ID, err)
			}
			if m.Protocol != "" {
				m.Protocol = strings.ToLower(m.Protocol)
				if m.Protocol != "tcp" && m.Protocol != "udp" {
					return nil, fmt.Errorf("rule %s: protocol must be tcp or udp", r.ID)
				}
			}
			rule := r
			rule.Match = m
			out.rules = append(out.rules, compiledRule{Rule: rule, rank: rank, specificity: spec, prefix: prefix, set: setID})
		}
		if r.Match.Protocol != "" || r.Match.Port != 0 {
			out.usesL4 = true
		}
	}
	if err := checkStaticConflicts(out.rules, inv); err != nil {
		return nil, err
	}
	if inv != nil {
		if err := checkEgressUses(uses, inv); err != nil {
			return nil, err
		}
		// The compiled result keeps its own copy: a later change to the caller's inventory
		// must not change what the compiled policy checks a context against.
		out.inventory = inv.Clone()
		out.inventoryVersion = inv.Version
	}
	return out, nil
}

// validateAction checks an action against the approved gateways and fills in the defaults of an
// egress action, so that every decision carries what the egress selector needs.
func validateAction(a *Action, approved map[string]bool) error {
	switch a.Kind {
	case "direct", "deny":
		if *a != (Action{Kind: a.Kind}) {
			return fmt.Errorf("%s action takes no gateway, backup_gateway, failure_mode or ipv6_mode", a.Kind)
		}
	case "egress":
		if a.Gateway == "" || !approved[a.Gateway] {
			return fmt.Errorf("egress gateway %q is not approved", a.Gateway)
		}
		if a.BackupGateway != "" {
			if a.BackupGateway == a.Gateway {
				return fmt.Errorf("backup gateway must differ from the primary gateway %q", a.Gateway)
			}
			if !approved[a.BackupGateway] {
				return fmt.Errorf("backup gateway %q is not approved", a.BackupGateway)
			}
		}
		switch a.FailureMode {
		case "":
			a.FailureMode = "FAIL_CLOSED"
		case "FAIL_CLOSED", "FAIL_OPEN":
		default:
			return fmt.Errorf("failure mode %q must be FAIL_CLOSED or FAIL_OPEN", a.FailureMode)
		}
		switch a.IPv6Mode {
		case "":
			a.IPv6Mode = "BLOCK" // ROUTING-AND-EGRESS.md §8: no native IPv6 escape unless explicitly allowed
		case "BLOCK", "TUNNEL", "DIRECT":
		default:
			return fmt.Errorf("IPv6 mode %q must be BLOCK, TUNNEL or DIRECT", a.IPv6Mode)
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
func normalizeDomain(v string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(v)), ".")
}

func validateDNSLabels(v string) error {
	if v == "" || len(v) > 253 || strings.ContainsAny(v, " /:\t\n") {
		return fmt.Errorf("invalid domain %q", v)
	}
	for _, label := range strings.Split(v, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid DNS label in %q", v)
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') && ch != '-' {
				return fmt.Errorf("domain %q must use ASCII labels (IDNs as punycode)", v)
			}
		}
	}
	return nil
}

// A complete DNS name cannot be an IP literal. A suffix is only a fragment, so it
// uses DNS label validation without the literal check.
func normalizeHostname(v, ipHint string) (string, error) {
	v = normalizeDomain(v)
	if looksLikeIPLiteral(v) {
		return "", fmt.Errorf("IP-like value %q is not a DNS name: %s", v, ipHint)
	}
	return v, validateDNSLabels(v)
}

// looksLikeIPLiteral also recognizes all-decimal dotted quads that the strict IP
// parser rejects. They must not be interpreted as DNS names instead.
func looksLikeIPLiteral(v string) bool {
	if _, err := netip.ParseAddr(v); err == nil {
		return true
	}
	parts := strings.SplitN(v, ".", 5)
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return false
		}
	}
	return true
}

func compileMatcher(m *Matcher) (int, netip.Prefix, error) {
	switch m.Kind {
	case "any":
		if m.Value != "" {
			return 0, netip.Prefix{}, fmt.Errorf("any matcher must not have value")
		}
		return 0, netip.Prefix{}, nil
	case "domain_exact":
		v, e := normalizeHostname(m.Value, "use a CIDR matcher for IP addresses")
		if e != nil {
			return 0, netip.Prefix{}, e
		}
		m.Value = v
		return 10000 + len(v), netip.Prefix{}, nil
	case "domain_suffix":
		v := normalizeDomain(strings.TrimPrefix(m.Value, "*."))
		if e := validateDNSLabels(v); e != nil {
			return 0, netip.Prefix{}, e
		}
		// A suffix of one label, such as *.com, covers a whole top-level domain.
		if !strings.Contains(v, ".") {
			return 0, netip.Prefix{}, fmt.Errorf("domain suffix *.%s must have at least two labels", v)
		}
		m.Value = "*." + v
		return 5000 + len(v), netip.Prefix{}, nil
	case "cidr":
		p, e := netip.ParsePrefix(m.Value)
		if e != nil {
			return 0, netip.Prefix{}, fmt.Errorf("invalid CIDR %q", m.Value)
		}
		p = p.Masked()
		// Destinations are unmapped before matching, so a rule must be too: ::ffff:10.0.0.0/104 is 10.0.0.0/8.
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		m.Value = p.String()
		return 1000 + p.Bits(), p, nil
	default:
		return 0, netip.Prefix{}, fmt.Errorf("unsupported matcher %q", m.Kind)
	}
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

// ResolveContext checks an evaluation context against the inventory and completes it.
//
// A context must not name a device, a region code or a group the inventory does not know.
// Evaluation would otherwise fall back to the broader scopes and still report a decision as if
// it were valid.
//
// For a device the inventory knows, the context must also agree with the device's membership:
// the region must be the device's region and every group one of its groups. The returned context
// then carries the whole membership, also where the caller left a field out. A context without
// the region or a group of its device would skip the deny rules of that scope and could answer
// allow where the device is denied. Without a device, an empty field means no scope of that kind.
//
// Evaluate does this for every context given to a strict compile. ResolveContext is for a caller
// that wants the completed context, or the error, before it evaluates.
func (inv *Inventory) ResolveContext(c Context) (Context, error) {
	if inv == nil {
		return Context{}, fmt.Errorf("inventory is required")
	}
	if err := inv.validate(); err != nil {
		return Context{}, err
	}
	return inv.resolveContext(c)
}

// resolveContext is ResolveContext for an inventory that has already been validated, by
// ResolveContext or by the compile that kept this copy.
func (inv *Inventory) resolveContext(c Context) (Context, error) {
	for _, s := range []Scope{{Kind: "device", ID: c.DeviceID}, {Kind: "region", ID: c.Region}} {
		if s.ID != "" && !inv.knows(s) {
			return Context{}, fmt.Errorf("%s %q is not in the inventory", s.Kind, s.ID)
		}
	}
	for _, g := range c.Groups {
		if !inv.knows(Scope{Kind: "group", ID: g}) {
			return Context{}, fmt.Errorf("group %q is not in the inventory", g)
		}
	}
	if m, ok := inv.Memberships[c.DeviceID]; ok {
		if c.Region != "" && !strings.EqualFold(c.Region, m.Region) {
			return Context{}, fmt.Errorf("device %q is in region %s, not %q", c.DeviceID, m.Region, c.Region)
		}
		for _, g := range c.Groups {
			if !slices.Contains(m.Groups, g) {
				return Context{}, fmt.Errorf("device %q is not in group %q", c.DeviceID, g)
			}
		}
		c.Region = m.Region
		c.Groups = slices.Clone(m.Groups)
	}
	return c, nil
}

// validate rejects IDs that could not be matched exactly, duplicates, and a membership that
// names something the inventory does not know.
func (inv *Inventory) validate() error {
	lists := []struct {
		name string
		ids  []string
		fold bool
	}{
		{"region", inv.Regions, true},
		{"group", inv.Groups, false},
		{"device", inv.Devices, false},
		{"egress gateway", inv.EgressGateways, false},
	}
	for _, l := range lists {
		seen := map[string]bool{}
		for _, id := range l.ids {
			if id == "" || id != strings.TrimSpace(id) {
				return fmt.Errorf("inventory %s ID %q is empty or has surrounding whitespace", l.name, id)
			}
			key := id
			if l.fold {
				key = strings.ToLower(key)
			}
			if seen[key] {
				return fmt.Errorf("inventory lists %s %q more than once", l.name, id)
			}
			seen[key] = true
		}
	}
	// A gateway is a device of the inventory like every other one: it has a region and may be
	// the device of a rule or of a context.
	for _, gw := range inv.EgressGateways {
		if !slices.Contains(inv.Devices, gw) {
			return fmt.Errorf("inventory egress gateway %q is not a device", gw)
		}
	}
	// The devices are visited in order, so that the first inconsistent one is reported.
	for _, id := range inv.Devices {
		m, ok := inv.Memberships[id]
		if !ok {
			return fmt.Errorf("inventory has no membership for device %q", id)
		}
		if !inv.knows(Scope{Kind: "region", ID: m.Region}) {
			return fmt.Errorf("membership of device %q: region %q is not in the inventory", id, m.Region)
		}
		seen := make(map[string]bool, len(m.Groups))
		for _, g := range m.Groups {
			if !inv.knows(Scope{Kind: "group", ID: g}) {
				return fmt.Errorf("membership of device %q: group %q is not in the inventory", id, g)
			}
			if seen[g] {
				return fmt.Errorf("membership of device %q lists group %q more than once", id, g)
			}
			seen[g] = true
		}
	}
	for id := range inv.Memberships {
		if !slices.Contains(inv.Devices, id) {
			return fmt.Errorf("inventory has a membership for the unknown device %q", id)
		}
	}
	if err := inv.validateDestinationSets(); err != nil {
		return err
	}
	return inv.validateEgressGraph()
}

// knows reports whether a scope names an entry of the inventory, judged as scopeMatches judges it.
func (inv *Inventory) knows(s Scope) bool {
	var ids []string
	switch s.Kind {
	case "global":
		return true
	case "region":
		ids = inv.Regions
	case "group":
		ids = inv.Groups
	case "device":
		ids = inv.Devices
	}
	for _, id := range ids {
		if sameScope(s, Scope{Kind: s.Kind, ID: id}) {
			return true
		}
	}
	return false
}

// sameScope reports whether two rules have the same scope, judged as scopeMatches judges it.
func sameScope(a, b Scope) bool {
	if a.Kind != b.Kind {
		return false
	}
	if a.Kind == "region" {
		return strings.EqualFold(a.ID, b.ID)
	}
	return a.ID == b.ID
}

// checkStaticConflicts rejects, at compile time, two allow rules that can select the same
// destination with different actions for one device. Protocol and port are predicates, not
// precedence, so a rule with a predicate overlaps the same rule without it. A bare any rule is a
// scoped default and never competes with a destination rule.
//
// The rules must be in the same scope, or in two groups that share a device: ROUTING-AND-EGRESS §4
// step 4 fails validation for a device that belongs to multiple groups whose equal-precedence
// rules conflict. Without an inventory there are no memberships, and that conflict is left to
// evaluation.
func checkStaticConflicts(rules []compiledRule, inv *Inventory) error {
	var shared map[string]map[string]bool
	if inv != nil {
		shared = sharedGroups(inv)
	}
	for i := range rules {
		a := rules[i]
		for j := i + 1; j < len(rules); j++ {
			b := rules[j]
			if a.Effect != "allow" || b.Effect != "allow" || a.Action == b.Action {
				continue
			}
			same := sameScope(a.Scope, b.Scope)
			// Two groups compete for a device only when both scopes are groups. A region and a
			// group may share an ID; they are different scopes, and the group wins by precedence.
			twoGroups := a.Scope.Kind == "group" && b.Scope.Kind == "group"
			if !same && !(twoGroups && shared[a.Scope.ID][b.Scope.ID]) {
				continue
			}
			if a.Match.Kind != b.Match.Kind || a.Match.Value != b.Match.Value || isScopedDefault(a) != isScopedDefault(b) {
				continue
			}
			protoOverlap := a.Match.Protocol == "" || b.Match.Protocol == "" || a.Match.Protocol == b.Match.Protocol
			portOverlap := a.Match.Port == 0 || b.Match.Port == 0 || a.Match.Port == b.Match.Port
			if protoOverlap && portOverlap {
				if !same {
					return fmt.Errorf("policy conflict: rules %s and %s select different actions for the same destinations for a device in groups %s and %s", a.ID, b.ID, a.Scope.ID, b.Scope.ID)
				}
				scope := a.Scope.Kind
				if a.Scope.ID != "" {
					scope = a.Scope.Kind + " " + a.Scope.ID
				}
				return fmt.Errorf("policy conflict: rules %s and %s select different actions for the same destinations in %s scope", a.ID, b.ID, scope)
			}
		}
	}
	return nil
}

// sharedGroups reports, for each group, the other groups that share a device with it.
func sharedGroups(inv *Inventory) map[string]map[string]bool {
	shared := make(map[string]map[string]bool)
	for _, m := range inv.Memberships {
		for _, a := range m.Groups {
			for _, b := range m.Groups {
				if a != b {
					if shared[a] == nil {
						shared[a] = make(map[string]bool)
					}
					shared[a][b] = true
				}
			}
		}
	}
	return shared
}
