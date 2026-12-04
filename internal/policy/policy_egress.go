package policy

import (
	"fmt"
	"slices"
)

// egressUse is one egress rule as the inventory sees it: the scope it applies to, the gateways
// it routes through and the destination set it matches by, if it does.
type egressUse struct {
	id              string
	scope           Scope
	gateway, backup string
	set             string
}

// checkEgressUses applies the hard filters of ROUTING-AND-EGRESS §6 that validation can decide
// for the whole fleet: a source must be authorized to use the gateway, and the gateway must
// accept the destination. A rule that no device of its scope could ever use is rejected, for
// the primary and for the backup alike. A rule is usable when at least one device of its scope
// is granted the gateway. The devices that are not granted cannot select that gateway.
//
// The gateways of the rule are not such devices. A policy action is used as a FIXED selection
// (a Binding in the inventory package builds the request), and a FIXED request that reaches the
// selection of a gateway, which is an IPv4 request or an IPv6 one in TUNNEL mode, is refused when
// its source is one of the configured gateways. A gateway never uses itself in any mode. Counting
// them would let a backup that only the primary gateway is granted pass validation, although
// nobody could use that backup path.
func checkEgressUses(uses []egressUse, inv *Inventory) error {
	for _, u := range uses {
		sources := slices.DeleteFunc(inv.devicesInScope(u.scope), func(id string) bool {
			return id == u.gateway || (u.backup != "" && id == u.backup)
		})
		for _, gw := range []struct{ id, name string }{{u.gateway, "egress gateway"}, {u.backup, "backup egress gateway"}} {
			if gw.id == "" {
				continue
			}
			if u.set != "" && !slices.Contains(inv.GatewayDestinationSets[gw.id], u.set) {
				return fmt.Errorf("rule %s: %s %q does not accept destination set %q", u.id, gw.name, gw.id, u.set)
			}
			if !anyAuthorized(sources, gw.id, inv.EgressAuthorizations) {
				switch u.scope.Kind {
				case "device":
					return fmt.Errorf("rule %s: device %q is not authorized to use %s %q", u.id, u.scope.ID, gw.name, gw.id)
				case "group":
					return fmt.Errorf("rule %s: no device in group %q is authorized to use %s %q", u.id, u.scope.ID, gw.name, gw.id)
				case "region":
					return fmt.Errorf("rule %s: no device in region %s is authorized to use %s %q", u.id, u.scope.ID, gw.name, gw.id)
				default:
					return fmt.Errorf("rule %s: no device is authorized to use %s %q", u.id, gw.name, gw.id)
				}
			}
		}
	}
	return nil
}

func anyAuthorized(devices []string, gateway string, grants map[string]map[string]bool) bool {
	for _, d := range devices {
		if grants[d][gateway] {
			return true
		}
	}
	return false
}

// devicesInScope returns the devices a scope covers, judged as evaluation judges it. It relies
// on the memberships, which validate() has checked to cover every device.
func (inv *Inventory) devicesInScope(s Scope) []string {
	var out []string
	for _, id := range inv.Devices {
		m := inv.Memberships[id]
		if scopeMatches(s, Context{DeviceID: id, Region: m.Region, Groups: m.Groups}) {
			out = append(out, id)
		}
	}
	return out
}

// validateEgressGraph rejects a grant or a gateway's destination sets that name something the
// inventory does not have, a grant that is false, and a device granted as its own gateway.
func (inv *Inventory) validateEgressGraph() error {
	for source, gateways := range inv.EgressAuthorizations {
		if !slices.Contains(inv.Devices, source) {
			return fmt.Errorf("inventory authorizes the unknown device %q to use an egress gateway", source)
		}
		for gateway, granted := range gateways {
			if !slices.Contains(inv.EgressGateways, gateway) {
				return fmt.Errorf("inventory authorizes device %q to use %q, which is not an egress gateway", source, gateway)
			}
			// The selector reads a false entry as no grant. A grant that is present but false
			// would look like an authorization to a reader of the inventory.
			if !granted {
				return fmt.Errorf("inventory has a disabled grant from %q to %q: remove a grant instead of disabling it", source, gateway)
			}
			if source == gateway {
				return fmt.Errorf("inventory authorizes device %q to be its own egress gateway", source)
			}
		}
	}
	for gateway, sets := range inv.GatewayDestinationSets {
		if !slices.Contains(inv.EgressGateways, gateway) {
			return fmt.Errorf("inventory lists destination sets for %q, which is not an egress gateway", gateway)
		}
		seen := make(map[string]bool, len(sets))
		for _, id := range sets {
			if _, ok := inv.DestinationSets[id]; !ok {
				return fmt.Errorf("inventory has gateway %q accept the unknown destination set %q", gateway, id)
			}
			if seen[id] {
				return fmt.Errorf("inventory has gateway %q accept destination set %q more than once", gateway, id)
			}
			seen[id] = true
		}
	}
	return nil
}
