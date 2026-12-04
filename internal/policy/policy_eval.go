package policy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// isScopedDefault reports whether r is the default of its scope. Only a bare any rule is:
// an any rule with a protocol or port predicate constrains the destination like any other rule.
func isScopedDefault(r compiledRule) bool {
	return r.Match.Kind == "any" && r.Match.Protocol == "" && r.Match.Port == 0
}

// normalizeDestination validates the destination once, before any rule is looked at,
// so the result does not depend on which rules happen to be in scope.
func (c *Compiled) normalizeDestination(d Destination) (Destination, netip.Addr, error) {
	var ip netip.Addr
	if d.Domain == "" && d.IP == "" {
		return d, ip, fmt.Errorf("destination needs a domain or an IP")
	}
	if d.Domain != "" {
		v, err := normalizeHostname(d.Domain, "put the address in destination.ip and leave destination.domain empty")
		if err != nil {
			return d, ip, err
		}
		d.Domain = v
	}
	if d.IP != "" {
		a, err := netip.ParseAddr(d.IP)
		// A zone identifies an interface, not a routable destination.
		if err != nil || a.Zone() != "" {
			return d, ip, fmt.Errorf("invalid destination IP %q", d.IP)
		}
		ip = a.Unmap() // ::ffff:10.1.2.3 is the same destination as 10.1.2.3 and must hit the same rules
	}
	d.Protocol = strings.ToLower(d.Protocol)
	if d.Protocol != "" && d.Protocol != "tcp" && d.Protocol != "udp" {
		return d, ip, fmt.Errorf("destination protocol %q must be tcp or udp", d.Protocol)
	}
	// A deny rule with a protocol or port predicate must never be skipped because a field is missing.
	if c.usesL4 && (d.Protocol == "" || d.Port == 0) {
		return d, ip, fmt.Errorf("destination needs both protocol and port: this policy has protocol or port predicates")
	}
	return d, ip, nil
}

// Evaluate follows ROUTING-AND-EGRESS.md §4:
//  1. any matching deny is a veto;
//  2. destination rules: narrowest scope with a match, then the most specific matcher;
//  3. scoped defaults (bare any rules): narrowest scope;
//  4. the policy default.
//
// For a strict compile the context is first checked against the inventory the policy was compiled
// with and completed from the membership of its device. The permissive compile has no inventory
// and evaluates the context as it is given.
func (c *Compiled) Evaluate(ctx Context, d Destination) (Decision, error) {
	if c.inventory != nil {
		resolved, err := c.inventory.resolveContext(ctx)
		if err != nil {
			return Decision{}, err
		}
		ctx = resolved
	}
	d, ip, err := c.normalizeDestination(d)
	if err != nil {
		return Decision{}, err
	}
	var rules, defaults []compiledRule
	for _, r := range c.rules {
		if !scopeMatches(r.Scope, ctx) || !matches(r, d, ip) {
			continue
		}
		if r.Effect == "deny" {
			return Decision{Action: Action{Kind: "deny"}, RuleIDs: []string{r.ID}, Reason: "security deny rule", ScopeKind: r.Scope.Kind, DestinationSet: r.set}, nil
		}
		if isScopedDefault(r) {
			defaults = append(defaults, r)
		} else {
			rules = append(rules, r)
		}
	}
	if len(rules) > 0 {
		return pick(rules, "destination rule: narrowest scope, then most specific match")
	}
	if len(defaults) > 0 {
		return pick(defaults, "scoped default: narrowest scope")
	}
	return Decision{Action: c.policy.Default, Reason: "policy default"}, nil
}

// pick returns the rule of the narrowest scope and, within it, the highest specificity.
// Rules of equal precedence must agree on the action. After the compile-time conflict check
// only rules of two different groups can still disagree.
func pick(found []compiledRule, reason string) (Decision, error) {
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
	tied := []compiledRule{best}
	ids := []string{best.ID}
	for _, r := range found[1:] {
		if r.rank != best.rank || r.specificity != best.specificity {
			break
		}
		ids = append(ids, r.ID)
		if r.Action != best.Action {
			return Decision{}, fmt.Errorf("policy conflict: equal-precedence rules %s have different actions", strings.Join(ids, ", "))
		}
		tied = append(tied, r)
	}
	return Decision{Action: best.Action, RuleIDs: ids, Reason: reason, ScopeKind: best.Scope.Kind, DestinationSet: destinationTag(tied)}, nil
}

// destinationTag is the destination set the decision names. The rules of equal precedence that
// matched share one action, and the compiler has checked that the gateways of that action accept
// the set of every rule among them that matched by set. Any of these sets is therefore a tag the
// gateway takes. One is named, by a convention that does not depend on the rule IDs: the smallest
// set ID. A decision that matched by set only through a rule that did not sort first must not
// lose its tag; the egress selector refuses a request without one.
func destinationTag(tied []compiledRule) string {
	tag := ""
	for _, r := range tied {
		if r.set != "" && (tag == "" || r.set < tag) {
			tag = r.set
		}
	}
	return tag
}

// matches assumes a destination that normalizeDestination has already accepted.
func matches(r compiledRule, d Destination, ip netip.Addr) bool {
	if r.Match.Protocol != "" && r.Match.Protocol != d.Protocol {
		return false
	}
	if r.Match.Port != 0 && r.Match.Port != d.Port {
		return false
	}
	switch r.Match.Kind {
	case "any":
		return true
	case "domain_exact":
		return d.Domain != "" && d.Domain == r.Match.Value
	case "domain_suffix":
		return d.Domain != "" && strings.HasSuffix(d.Domain, r.Match.Value[1:]) // "*.example.com": subdomains only, not the apex
	case "cidr":
		return ip.IsValid() && r.prefix.Contains(ip)
	}
	return false
}
