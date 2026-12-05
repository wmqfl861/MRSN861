package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// DestinationSet is a named list of destinations, with the reference to the record in which the
// owner confirmed that they may be reached through egress (ROUTING-AND-EGRESS §10).
type DestinationSet struct {
	ComplianceRef string
	Matchers      []Matcher
}

// NormalizeDestinationSet validates the matchers of a destination set and returns them in their
// normalized spelling, without changing the input. A member carries no protocol or port: those
// are predicates of the rule that uses the set.
func NormalizeDestinationSet(matchers []Matcher) ([]Matcher, error) {
	if len(matchers) == 0 {
		return nil, fmt.Errorf("a destination set needs at least one matcher")
	}
	out := make([]Matcher, 0, len(matchers))
	for i, m := range matchers {
		if m.Protocol != "" || m.Port != 0 {
			return nil, fmt.Errorf("destination set matcher %d takes no protocol or port; put them on the rule", i+1)
		}
		// "any" would route every destination through egress. A set inside a set would let a
		// definition change under a rule that names the outer set.
		switch m.Kind {
		case "any":
			return nil, fmt.Errorf("destination set matcher %d: %q would make every destination a member", i+1, m.Kind)
		case "set":
			return nil, fmt.Errorf("destination set matcher %d: kind %q is not allowed inside a set", i+1, m.Kind)
		case "domain_exact", "domain_suffix", "cidr":
		default:
			return nil, fmt.Errorf("destination set matcher %d: kind %q is not supported", i+1, m.Kind)
		}
		if _, _, err := compileMatcher(&m); err != nil {
			return nil, fmt.Errorf("destination set matcher %d: %w", i+1, err)
		}
		out = append(out, m)
	}
	// Two spellings of one matcher would be two rules of equal precedence for one destination.
	seen := make(map[string]bool, len(out))
	for _, m := range out {
		key := m.Kind + " " + m.Value
		if seen[key] {
			return nil, fmt.Errorf("destination set lists %s %q more than once", m.Kind, m.Value)
		}
		seen[key] = true
	}
	return out, nil
}

// destinationSet resolves the ID of a destination set. A set is defined by the inventory, so
// without one there is nothing to resolve it against.
func destinationSet(id string, inv *Inventory) (DestinationSet, error) {
	if strings.TrimSpace(id) == "" {
		return DestinationSet{}, fmt.Errorf("destination set ID is required")
	}
	if inv == nil {
		return DestinationSet{}, fmt.Errorf("destination set %q cannot be resolved without an inventory", id)
	}
	set, ok := inv.DestinationSets[id]
	if !ok {
		return DestinationSet{}, fmt.Errorf("destination set %q is not in the inventory", id)
	}
	return set, nil
}

// validateDestinationSets rejects a set that could not be matched exactly, that lacks the
// owner's confirmation, or whose matchers are not valid. A set nothing uses is checked as well:
// the inventory is valid or it is not.
func (inv *Inventory) validateDestinationSets() error {
	for _, id := range slices.Sorted(maps.Keys(inv.DestinationSets)) {
		set := inv.DestinationSets[id]
		if id == "" || id != strings.TrimSpace(id) {
			return fmt.Errorf("destination set ID %q is empty or has surrounding whitespace", id)
		}
		// The file inventory refuses the character; an inventory built in Go is checked here.
		if id == "*" {
			return fmt.Errorf("destination set ID %q is reserved: the egress selector refuses it as a destination tag in every mode", id)
		}
		if strings.TrimSpace(set.ComplianceRef) == "" {
			return fmt.Errorf("destination set %q needs compliance_ref, the owner's confirmation of the destination", id)
		}
		if _, err := NormalizeDestinationSet(set.Matchers); err != nil {
			return fmt.Errorf("destination set %q: %w", id, err)
		}
	}
	return nil
}
