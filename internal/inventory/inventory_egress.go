package inventory

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/wmqfl861/MRSN861/internal/egress"
	"github.com/wmqfl861/MRSN861/internal/policy"
)

// ErrNoDestinationTag is returned by Binding.Request for an egress decision that no gateway can
// be told to carry. The tag of a request is the destination set that a winning rule matched by. A
// decision for which no winning rule matched by a set names none: the rules that won use explicit
// matchers, or are a bare any rule. A set rule may have matched and lost. The decision is
// returned with it.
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

// Binding is a compiled policy together with the inventory it was compiled against. A decision is
// evaluated through it for the device named to Request, and the request names that same device as
// its source. The policy cannot be one that was compiled against anything but this inventory.
// What happens to the request afterwards is the caller's: it is writable, and the selector trusts
// the source it names, so the caller has to be sure that it is used for the device it was made.
//
// A binding keeps its own copy of the inventory value and does not change. A new inventory is a
// new binding; see Compile.
type Binding struct {
	inv      *Inventory
	compiled *policy.Compiled
}

// Compile compiles the policy against this inventory and returns the binding of the two. It uses
// the private view of the inventory: the copy that PolicyInventory hands out is the caller's, and
// whatever is changed in it never reaches what the compiled policy expands a destination set to.
//
// The binding keeps a copy of the inventory value. The maps and slices of an inventory are never
// written after New, so the copy shares them safely; what it keeps out is a reload that assigns a
// new inventory over the old object. A binding therefore keeps answering with what it was made
// from. Who reloads the inventory compiles the policy against the new inventory and retires the
// old binding. A grant revoked in the new inventory reaches neither a request that the old
// binding already returned nor one it builds afterwards: who needs a revocation to take effect at
// once evaluates the requests not yet executed through the new binding.
func (i *Inventory) Compile(p policy.Policy) (*Binding, error) {
	snapshot := *i
	compiled, err := policy.CompileWithInventory(p, snapshot.view.Clone())
	if err != nil {
		return nil, err
	}
	return &Binding{inv: &snapshot, compiled: compiled}, nil
}

// Request evaluates the policy for the source device and the destination. For an egress decision
// it also builds the request of the egress selector; for any other decision the request is nil,
// because there is no gateway to select.
//
// This is the one place where an action becomes a selector request. The primary and the backup
// of an action are a FIXED selection: the request names them as the configured gateways, in that
// order, and the selector keeps that order. Validation of a policy relies on this. It does not
// count the gateways of a rule as devices that can use the rule: a gateway never uses itself, and
// a FIXED request that reaches the selection of a gateway, which is an IPv4 request or an IPv6
// one in TUNNEL mode, is refused when its source is one of the configured gateways.
//
// The request carries the gateways in the state the inventory defines, the grants of the fleet,
// and the address family of a destination given as an IP literal. It carries no observation. The
// caller sets Now and DirectAllowed, sets IsIPv6 for a destination given only as a DNS name, and
// adds health, reachability and a measurement to every candidate, before it calls egress.Select:
// a candidate without a current measurement is never eligible. When the device already uses a
// gateway, the caller also passes it as CurrentGateway with the time of its selection as
// CurrentSince; without them the selector does not keep the minimum dwell and may switch back to
// the primary as soon as it recovers.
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
		return decision, nil, fmt.Errorf("%w: no winning rule provides a destination set, so there is no tag to hand to a gateway", ErrNoDestinationTag)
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
	// The destination has been validated by the evaluation. An IPv4-mapped literal is an IPv4
	// destination.
	if ip, err := netip.ParseAddr(d.IP); err == nil {
		req.IsIPv6 = ip.Is6() && !ip.Is4In6()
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
