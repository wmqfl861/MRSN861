package inventory

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/wmqfl861/MRSN861/internal/egress"
	"github.com/wmqfl861/MRSN861/internal/policy"
)

var (
	// ErrNoDestinationTag is returned by Binding.Request for an egress decision that no gateway
	// can be told to carry. The destination set is the tag of a selection, and a rule with
	// explicit matchers, or a bare any rule, names no set. The decision is returned with it.
	ErrNoDestinationTag = errors.New("the decision names no destination set")

	// ErrNotCompiledAgainstInventory is returned by Bind for a policy that was compiled
	// permissively, or against an inventory built without a version. Nothing of it can be bound.
	ErrNotCompiledAgainstInventory = errors.New("the policy was not compiled against a versioned inventory")

	// ErrInventoryChanged is returned by Bind for a policy that was compiled against another
	// version of the inventory. A decision of that policy may name a destination set whose
	// content has changed since.
	ErrInventoryChanged = errors.New("the policy was compiled against another version of the inventory")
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

// Binding is a compiled policy together with the inventory it was compiled against, at one
// version. A decision is evaluated through it for the device that will use the request, and the
// request is built from that decision and that inventory. A decision therefore cannot be made for
// one device and handed to another, and it cannot outlive the version of the inventory it was
// made against.
type Binding struct {
	inv      *Inventory
	compiled *policy.Compiled
}

// Bind joins a policy compiled with CompileWithInventory to the inventory it was compiled
// against. The compiled policy keeps the version of that inventory; a policy of another version
// is refused, because a decision of an earlier version could otherwise name a destination set
// whose content has changed, and select a gateway for a destination that is no longer in it.
func (i *Inventory) Bind(compiled *policy.Compiled) (*Binding, error) {
	if compiled == nil {
		return nil, errors.New("the policy is required")
	}
	version := compiled.InventoryVersion()
	switch {
	case version == "":
		return nil, fmt.Errorf("%w: compile it with the inventory's PolicyInventory, which carries the version", ErrNotCompiledAgainstInventory)
	case version != i.version:
		return nil, fmt.Errorf("%w: the policy has %s, the inventory is %s; compile it again against this inventory and evaluate afresh", ErrInventoryChanged, version, i.version)
	}
	return &Binding{inv: i, compiled: compiled}, nil
}

// Request evaluates the policy for the source device and the destination. For an egress decision
// it also builds the request of the egress selector; for any other decision the request is nil,
// because there is no gateway to select.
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
func (b *Binding) Request(source string, d policy.Destination) (policy.Decision, *egress.Request, error) {
	if source == "" {
		return policy.Decision{}, nil, errors.New("the source device is required")
	}
	// The compiled policy completes the context from the membership of the device, and refuses a
	// device the inventory does not know.
	decision, err := b.compiled.Evaluate(policy.Context{DeviceID: source}, d)
	if err != nil {
		return policy.Decision{}, nil, err
	}
	if decision.Action.Kind != "egress" {
		return decision, nil, nil
	}
	if decision.DestinationSet == "" {
		return decision, nil, fmt.Errorf("%w: a rule with explicit matchers, or a bare any rule, has no tag to hand to a gateway", ErrNoDestinationTag)
	}
	req := &egress.Request{
		Mode:                  egress.ModeFixed,
		SourceDevice:          source,
		PrimaryGateway:        decision.Action.Gateway,
		Destination:           decision.DestinationSet,
		FailureMode:           egress.FailureMode(decision.Action.FailureMode),
		IPv6Mode:              egress.IPv6Mode(decision.Action.IPv6Mode),
		GatewayAuthorizations: b.inv.Authorizations(),
	}
	configured := []string{decision.Action.Gateway}
	if decision.Action.BackupGateway != "" {
		req.BackupGateways = []string{decision.Action.BackupGateway}
		configured = append(configured, decision.Action.BackupGateway)
	}
	for _, id := range configured {
		candidate, ok := b.inv.GatewayCandidate(id)
		if !ok {
			return decision, nil, fmt.Errorf("gateway %q of the decision is not an egress gateway in the inventory", id)
		}
		req.Candidates = append(req.Candidates, candidate)
	}
	return decision, req, nil
}
