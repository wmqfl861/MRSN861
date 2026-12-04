// Package inventory holds the owner's record of the fleet: every MRSN device, its region, its
// groups and the roles it holds, and which devices act as egress gateways.
//
// The record is declarative and reviewed like the policy: it is desired state. It is not an
// observation of the substrate and does not replace the enrollment record. A region or a group
// is metadata. It never grants access and does not prove that a route exists.
package inventory

import (
	"fmt"
	"regexp"
	"slices"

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

// idPattern is the charset of device and group IDs. It is the one enrollment accepts for a
// device ID and the NetBird adapter accepts for a resource ID.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// File is the inventory as it is written and reviewed.
type File struct {
	Version int      `json:"version"`
	Groups  []string `json:"groups,omitempty"`
	Devices []Device `json:"devices"`
}

// Device is one MRSN device. ID is the MRSN device ID, which is stable and is neither the
// substrate peer ID nor an address.
type Device struct {
	ID     string   `json:"id"`
	Region string   `json:"region"`
	Groups []string `json:"groups,omitempty"`
	Roles  []string `json:"roles"`
}

// HasRole reports whether the device holds the given role.
func (d Device) HasRole(role string) bool { return slices.Contains(d.Roles, role) }

// Inventory is immutable once New has returned it. Accessors return copies, so changing a result
// never changes the inventory.
type Inventory struct {
	regions  []string
	groups   []string
	devices  map[string]Device
	ids      []string
	gateways []string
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
// a region of the registry, and is stored as that region's code.
func New(f File, reg *regions.Registry) (*Inventory, error) {
	if f.Version != 1 {
		return nil, fmt.Errorf("unsupported inventory version %d", f.Version)
	}
	if reg == nil {
		return nil, fmt.Errorf("region registry is required")
	}
	inv := &Inventory{devices: make(map[string]Device, len(f.Devices))}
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
		inv.devices[d.ID] = d
		inv.ids = append(inv.ids, d.ID)
		if d.HasRole(RoleEgress) {
			inv.gateways = append(inv.gateways, d.ID)
		}
	}
	slices.Sort(inv.ids)
	slices.Sort(inv.gateways)
	memberships := make(map[string]policy.Membership, len(inv.devices))
	for id, d := range inv.devices {
		memberships[id] = policy.Membership{Region: d.Region, Groups: slices.Clone(d.Groups)}
	}
	inv.view = policy.Inventory{
		Regions:        slices.Clone(inv.regions),
		Groups:         slices.Clone(inv.groups),
		Devices:        slices.Clone(inv.ids),
		EgressGateways: slices.Clone(inv.gateways),
		Memberships:    memberships,
	}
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

// PolicyInventory returns the inventory as the policy compiler reads it: the known scope IDs,
// the devices that hold the EGRESS role, and the region and the groups of every device. Each
// call returns a new copy.
func (i *Inventory) PolicyInventory() *policy.Inventory { return i.view.Clone() }

func cloneDevice(d Device) Device {
	d.Groups, d.Roles = slices.Clone(d.Groups), slices.Clone(d.Roles)
	return d
}
