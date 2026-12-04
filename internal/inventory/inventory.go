// Package inventory holds the owner's record of the fleet: every MRSN device, its region, its
// groups and the roles it holds, which devices act as egress gateways and what they may carry,
// and which device may use which gateway.
//
// The record is declarative and reviewed like the policy: it is desired state. It is not an
// observation of the substrate and does not replace the enrollment record. A region or a group
// is metadata. It never grants access and does not prove that a route exists.
package inventory

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/wmqfl861/MRSN861/internal/policy"
	"github.com/wmqfl861/MRSN861/internal/regions"
	"github.com/wmqfl861/MRSN861/internal/strictjson"
)

// Roles a device may hold. Every device has PEER. The others are privileged and must be listed.
const (
	RolePeer        = "PEER"
	RoleRelay       = "RELAY"
	RoleEgress      = "EGRESS"
	RoleRoutingPeer = "ROUTING_PEER"
)

// idPattern is the charset of device, group and destination set IDs. It is the one enrollment
// accepts for a device ID and the NetBird adapter accepts for a resource ID.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// File is the inventory as it is written and reviewed.
type File struct {
	Version         int              `json:"version"`
	Groups          []string         `json:"groups,omitempty"`
	Devices         []Device         `json:"devices"`
	EgressGrants    []Grant          `json:"egress_grants,omitempty"`
	DestinationSets []DestinationSet `json:"destination_sets,omitempty"`
}

// Device is one MRSN device. ID is the MRSN device ID, which is stable and is neither the
// substrate peer ID nor an address.
type Device struct {
	ID     string   `json:"id"`
	Region string   `json:"region"`
	Groups []string `json:"groups,omitempty"`
	Roles  []string `json:"roles"`
	// Egress is required of a device with the EGRESS role and of no other device.
	Egress *Egress `json:"egress,omitempty"`
}

// HasRole reports whether the device holds the given role.
func (d Device) HasRole(role string) bool { return slices.Contains(d.Roles, role) }

// Egress is what an egress gateway may carry. A flag that is left out is false: a gateway is
// not enabled, and does not carry IPv6, unless the inventory says so.
type Egress struct {
	Enabled bool `json:"enabled"`
	// SupportsIPv6 says that the gateway can tunnel IPv6. BLOCK stays the default of every
	// egress rule until the owner allows otherwise.
	SupportsIPv6 bool `json:"supports_ipv6"`
	// DestinationSets lists the destination sets the gateway forwards to. The gateway forwards
	// nothing else. The tag the egress selector matches is the ID of the set.
	DestinationSets []string `json:"destination_sets,omitempty"`
}

// Grant authorizes one source device to use one egress gateway. The EGRESS role of the gateway
// and this grant are two separate approvals (DATA-MODEL, egress_candidates).
type Grant struct {
	Source  string `json:"source"`
	Gateway string `json:"gateway"`
}

// DestinationSet is a named, versioned list of destinations and the reference to the record in
// which the owner confirmed them (ROUTING-AND-EGRESS §10). Rules and gateways refer to it by ID.
type DestinationSet struct {
	ID            string           `json:"id"`
	Version       int              `json:"version"`
	ComplianceRef string           `json:"compliance_ref"`
	Matchers      []policy.Matcher `json:"matchers"`
}

// Inventory is immutable once New has returned it. Accessors return copies, so changing a result
// never changes the inventory.
type Inventory struct {
	regions  []string
	groups   []string
	devices  map[string]Device
	ids      []string
	gateways []string
	grants   []Grant
	auth     map[string]map[string]bool
	sets     map[string]DestinationSet
	setIDs   []string
	version  string
	view     policy.Inventory
}

// Parse reads the inventory document. It rejects unknown fields, trailing content and duplicate
// keys, including keys that differ only by case.
func Parse(data []byte) (File, error) {
	var f File
	if err := strictjson.Decode(data, &f); err != nil {
		return File{}, fmt.Errorf("decode inventory: %w", err)
	}
	return f, nil
}

// New validates the inventory against the region registry. Every device region must resolve to
// a region of the registry, and is stored as that region's code. Every reference must name
// something the inventory defines.
func New(f File, reg *regions.Registry) (*Inventory, error) {
	if f.Version != 1 {
		return nil, fmt.Errorf("unsupported inventory version %d", f.Version)
	}
	if reg == nil {
		return nil, fmt.Errorf("region registry is required")
	}
	inv := &Inventory{
		devices: make(map[string]Device, len(f.Devices)),
		auth:    make(map[string]map[string]bool, len(f.EgressGrants)),
		sets:    make(map[string]DestinationSet, len(f.DestinationSets)),
	}
	for _, r := range reg.List() { // sorted by code
		inv.regions = append(inv.regions, r.Code)
	}
	known := make(map[string]bool, len(f.Groups))
	for _, g := range f.Groups {
		if !idPattern.MatchString(g) {
			return nil, fmt.Errorf("invalid group ID %q: it must match %s", g, idPattern)
		}
		if known[g] {
			return nil, fmt.Errorf("group %q is listed more than once", g)
		}
		known[g] = true
		inv.groups = append(inv.groups, g)
	}
	slices.Sort(inv.groups)
	// The sets come first: a gateway refers to them.
	for _, set := range f.DestinationSets {
		if !idPattern.MatchString(set.ID) {
			return nil, fmt.Errorf("invalid destination set ID %q: it must match %s", set.ID, idPattern)
		}
		if _, ok := inv.sets[set.ID]; ok {
			return nil, fmt.Errorf("destination set %q is listed more than once", set.ID)
		}
		if set.Version < 1 {
			return nil, fmt.Errorf("destination set %q: version must be at least 1, got %d", set.ID, set.Version)
		}
		set.ComplianceRef = strings.TrimSpace(set.ComplianceRef)
		if set.ComplianceRef == "" {
			return nil, fmt.Errorf("destination set %q: compliance_ref is required: it is the owner's confirmation of the destinations", set.ID)
		}
		matchers, err := policy.NormalizeDestinationSet(set.Matchers)
		if err != nil {
			return nil, fmt.Errorf("destination set %q: %w", set.ID, err)
		}
		set.Matchers = matchers
		inv.sets[set.ID] = set
		inv.setIDs = append(inv.setIDs, set.ID)
	}
	slices.Sort(inv.setIDs)
	for _, d := range f.Devices {
		if !idPattern.MatchString(d.ID) {
			return nil, fmt.Errorf("invalid device ID %q: it must match %s", d.ID, idPattern)
		}
		if _, ok := inv.devices[d.ID]; ok {
			return nil, fmt.Errorf("device %q is listed more than once", d.ID)
		}
		region, ok := reg.Resolve(d.Region)
		if !ok {
			return nil, fmt.Errorf("device %q: region %q is not in the region registry", d.ID, d.Region)
		}
		d.Region = region.Code
		d.Groups, d.Roles = slices.Clone(d.Groups), slices.Clone(d.Roles)
		slices.Sort(d.Groups)
		slices.Sort(d.Roles)
		for _, g := range d.Groups {
			if !known[g] {
				return nil, fmt.Errorf("device %q: unknown group %q", d.ID, g)
			}
		}
		if g := firstDuplicate(d.Groups); g != "" {
			return nil, fmt.Errorf("device %q lists group %q more than once", d.ID, g)
		}
		if len(d.Roles) == 0 {
			return nil, fmt.Errorf("device %q: roles are required and must include PEER", d.ID)
		}
		for _, role := range d.Roles {
			if !validRole(role) {
				return nil, fmt.Errorf("device %q: unknown role %q", d.ID, role)
			}
		}
		if role := firstDuplicate(d.Roles); role != "" {
			return nil, fmt.Errorf("device %q lists role %q more than once", d.ID, role)
		}
		if !d.HasRole(RolePeer) {
			return nil, fmt.Errorf("device %q: the PEER role is required", d.ID)
		}
		// Constraints without the role would describe a gateway that is not one; the role
		// without constraints would be a gateway whose limits nobody has stated.
		switch gateway := d.HasRole(RoleEgress); {
		case gateway && d.Egress == nil:
			return nil, fmt.Errorf("device %q: the EGRESS role needs its egress constraints", d.ID)
		case !gateway && d.Egress != nil:
			return nil, fmt.Errorf("device %q: egress constraints without the EGRESS role", d.ID)
		}
		if d.Egress != nil {
			d.Egress = &Egress{Enabled: d.Egress.Enabled, SupportsIPv6: d.Egress.SupportsIPv6, DestinationSets: slices.Clone(d.Egress.DestinationSets)}
			slices.Sort(d.Egress.DestinationSets)
			for _, id := range d.Egress.DestinationSets {
				if _, ok := inv.sets[id]; !ok {
					return nil, fmt.Errorf("device %q: unknown destination set %q", d.ID, id)
				}
			}
			if id := firstDuplicate(d.Egress.DestinationSets); id != "" {
				return nil, fmt.Errorf("device %q lists destination set %q more than once", d.ID, id)
			}
		}
		inv.devices[d.ID] = d
		inv.ids = append(inv.ids, d.ID)
		if d.HasRole(RoleEgress) {
			inv.gateways = append(inv.gateways, d.ID)
		}
	}
	slices.Sort(inv.ids)
	slices.Sort(inv.gateways)
	// The grants come last: both of their ends have to exist.
	type pair struct{ source, gateway string }
	seen := make(map[pair]bool, len(f.EgressGrants))
	for _, g := range f.EgressGrants {
		if _, ok := inv.devices[g.Source]; !ok {
			return nil, fmt.Errorf("egress grant: source device %q is not in the inventory", g.Source)
		}
		gateway, ok := inv.devices[g.Gateway]
		if !ok {
			return nil, fmt.Errorf("egress grant: gateway %q is not in the inventory", g.Gateway)
		}
		if !gateway.HasRole(RoleEgress) {
			return nil, fmt.Errorf("egress grant: gateway %q does not hold the EGRESS role", g.Gateway)
		}
		// Self-egress is a loop by construction (ROUTING-AND-EGRESS §9).
		if g.Source == g.Gateway {
			return nil, fmt.Errorf("egress grant: device %q cannot be its own gateway", g.Source)
		}
		p := pair{g.Source, g.Gateway}
		if seen[p] {
			return nil, fmt.Errorf("egress grant from %q to %q is listed more than once", g.Source, g.Gateway)
		}
		seen[p] = true
		inv.grants = append(inv.grants, g)
		if inv.auth[g.Source] == nil {
			inv.auth[g.Source] = make(map[string]bool)
		}
		inv.auth[g.Source][g.Gateway] = true
	}
	slices.SortFunc(inv.grants, func(a, b Grant) int {
		if a.Source != b.Source {
			return strings.Compare(a.Source, b.Source)
		}
		return strings.Compare(a.Gateway, b.Gateway)
	})

	memberships := make(map[string]policy.Membership, len(inv.devices))
	for id, d := range inv.devices {
		memberships[id] = policy.Membership{Region: d.Region, Groups: slices.Clone(d.Groups)}
	}
	sets := make(map[string]policy.DestinationSet, len(inv.sets))
	for id, set := range inv.sets {
		sets[id] = policy.DestinationSet{ComplianceRef: set.ComplianceRef, Matchers: slices.Clone(set.Matchers)}
	}
	grants := make(map[string]map[string]bool, len(inv.auth))
	for source, gateways := range inv.auth {
		grants[source] = maps.Clone(gateways)
	}
	gatewaySets := make(map[string][]string, len(inv.gateways))
	for _, id := range inv.gateways {
		gatewaySets[id] = slices.Clone(inv.devices[id].Egress.DestinationSets)
	}
	inv.view = policy.Inventory{
		Regions:                slices.Clone(inv.regions),
		Groups:                 slices.Clone(inv.groups),
		Devices:                slices.Clone(inv.ids),
		EgressGateways:         slices.Clone(inv.gateways),
		Memberships:            memberships,
		DestinationSets:        sets,
		EgressAuthorizations:   grants,
		GatewayDestinationSets: gatewaySets,
	}
	// The version is computed from everything the inventory states. The compiler's view alone
	// does not carry the constraints of a gateway or the roles of a device.
	constraints := make(map[string]Egress, len(inv.gateways))
	roles := make(map[string][]string, len(inv.devices))
	for id, d := range inv.devices {
		roles[id] = slices.Clone(d.Roles)
		if d.Egress != nil {
			constraints[id] = *cloneEgress(d.Egress)
		}
	}
	setVersions := make(map[string]int, len(inv.sets))
	for id, set := range inv.sets {
		setVersions[id] = set.Version
	}
	version, err := contentVersion(&inv.view, constraints, roles, setVersions)
	if err != nil {
		return nil, err
	}
	inv.version, inv.view.Version = version, version
	return inv, nil
}

func validRole(role string) bool {
	return role == RolePeer || role == RoleRelay || role == RoleEgress || role == RoleRoutingPeer
}

// firstDuplicate returns the first value of a sorted list that the list contains again, or "".
func firstDuplicate(sorted []string) string {
	if len(sorted) < 2 {
		return ""
	}
	for i, v := range sorted[1:] {
		if v == sorted[i] {
			return v
		}
	}
	return ""
}

// Devices returns every device, sorted by ID.
func (i *Inventory) Devices() []Device {
	out := make([]Device, 0, len(i.ids))
	for _, id := range i.ids {
		out = append(out, cloneDevice(i.devices[id]))
	}
	return out
}

// Device returns the device with the given ID.
func (i *Inventory) Device(id string) (Device, bool) {
	d, ok := i.devices[id]
	return cloneDevice(d), ok
}

// Groups returns the group IDs, sorted.
func (i *Inventory) Groups() []string { return slices.Clone(i.groups) }

// EgressGrants returns every grant, sorted by source and then by gateway.
func (i *Inventory) EgressGrants() []Grant { return slices.Clone(i.grants) }

// DestinationSets returns every destination set, sorted by ID.
func (i *Inventory) DestinationSets() []DestinationSet {
	out := make([]DestinationSet, 0, len(i.setIDs))
	for _, id := range i.setIDs {
		set := i.sets[id]
		set.Matchers = slices.Clone(set.Matchers)
		out = append(out, set)
	}
	return out
}

// PolicyInventory returns the inventory as the policy compiler reads it: the known scope IDs,
// the devices that hold the EGRESS role, the region and the groups of every device, and the
// destination sets. Each call returns a new copy.
func (i *Inventory) PolicyInventory() *policy.Inventory { return i.view.Clone() }

// Version identifies the content of the inventory. Two inventories with the same version state
// the same, whatever the spelling of their files; anything they state changes it. A compiled
// policy keeps the version of the inventory it was compiled against, and Bind refuses to bind a
// policy to an inventory of another version.
func (i *Inventory) Version() string { return i.version }

func cloneDevice(d Device) Device {
	d.Groups, d.Roles = slices.Clone(d.Groups), slices.Clone(d.Roles)
	d.Egress = cloneEgress(d.Egress)
	return d
}

func cloneEgress(e *Egress) *Egress {
	if e == nil {
		return nil
	}
	return &Egress{Enabled: e.Enabled, SupportsIPv6: e.SupportsIPv6, DestinationSets: slices.Clone(e.DestinationSets)}
}
