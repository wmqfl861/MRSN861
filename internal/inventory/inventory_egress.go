package inventory

import (
	"maps"
	"slices"

	"github.com/wmqfl861/MRSN861/internal/egress"
)

// Authorizations returns the grants as the snapshot egress.Select reads from
// Request.GatewayAuthorizations: Authorizations()[source][gateway] is true exactly for the grants
// of the inventory. A device without a grant has no entry, which the selector denies. The
// selector consumes this snapshot; it does not read the inventory.
func (i *Inventory) Authorizations() map[string]map[string]bool {
	out := make(map[string]map[string]bool, len(i.auth))
	for source, gateways := range i.auth {
		out[source] = maps.Clone(gateways)
	}
	return out
}

// GatewayCandidate returns the state of the egress gateway id as the inventory defines it: the
// EGRESS role, whether it is enabled, the address families it carries and the destination sets
// it accepts. Health, reachability and measurements are observations, not inventory; the caller
// adds them before it selects. The second result is false for any other device.
func (i *Inventory) GatewayCandidate(id string) (egress.Candidate, bool) {
	d, ok := i.devices[id]
	if !ok || d.Egress == nil {
		return egress.Candidate{}, false
	}
	return egress.Candidate{
		ID:                  id,
		Approved:            true,
		Enabled:             d.Egress.Enabled,
		SupportsIPv6:        d.Egress.SupportsIPv6,
		AllowedDestinations: slices.Clone(d.Egress.DestinationSets),
	}, true
}
