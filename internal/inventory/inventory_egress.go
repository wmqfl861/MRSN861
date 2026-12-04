package inventory

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/wmqfl861/MRSN861/internal/egress"
	"github.com/wmqfl861/MRSN861/internal/policy"
)

// ErrNoDestinationTag is returned for a decision that no gateway can be told to carry: a rule
// with explicit matchers names no destination set, and the set is the tag of a selection.
var ErrNoDestinationTag = errors.New("the decision names no destination set")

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

// SelectionRequest turns a decision of the policy into the request of the egress selector, on
// behalf of a source device.
//
// This is the one place where an action becomes a selector request. The primary and the backup
// of an action are a FIXED selection: the request names them as the configured gateways, in that
// order, and the selector keeps that order. Validation of a policy relies on this. It does not
// count the gateways of a rule as devices that can use the rule, because the selector refuses a
// FIXED request whose source is one of the configured gateways.
//
// The request carries the gateways in the state the inventory defines and the grants of the
// fleet. It carries no observation. The caller sets Now, IsIPv6, DirectAllowed and its current
// selection, and adds health, reachability and a measurement to every candidate, before it calls
// egress.Select: a candidate without a current measurement is never eligible.
func (i *Inventory) SelectionRequest(d policy.Decision, source string) (egress.Request, error) {
	if d.Action.Kind != "egress" {
		what := d.Action.Kind
		if what == "" {
			what = "no action"
		}
		return egress.Request{}, fmt.Errorf("the decision is not an egress decision: %s", what)
	}
	if d.DestinationSet == "" {
		return egress.Request{}, fmt.Errorf("%w: a rule with explicit matchers has no tag to hand to a gateway", ErrNoDestinationTag)
	}
	if _, ok := i.sets[d.DestinationSet]; !ok {
		return egress.Request{}, fmt.Errorf("destination set %q is not in the inventory", d.DestinationSet)
	}
	configured := []string{d.Action.Gateway}
	if d.Action.BackupGateway != "" {
		configured = append(configured, d.Action.BackupGateway)
	}
	req := egress.Request{
		Mode:                  egress.ModeFixed,
		SourceDevice:          source,
		PrimaryGateway:        d.Action.Gateway,
		Destination:           d.DestinationSet,
		FailureMode:           egress.FailureMode(d.Action.FailureMode),
		IPv6Mode:              egress.IPv6Mode(d.Action.IPv6Mode),
		GatewayAuthorizations: i.Authorizations(),
	}
	if d.Action.BackupGateway != "" {
		req.BackupGateways = []string{d.Action.BackupGateway}
	}
	for _, id := range configured {
		candidate, ok := i.GatewayCandidate(id)
		if !ok {
			return egress.Request{}, fmt.Errorf("gateway %q is not an egress gateway in the inventory", id)
		}
		req.Candidates = append(req.Candidates, candidate)
	}
	return req, nil
}
