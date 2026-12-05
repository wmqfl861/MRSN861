// Package reconcile checks that the inventory and the enrollment records agree.
//
// The inventory is the desired state: which devices exist and which roles each holds. The
// enrollment records are the evidence: for each device, the request the owner approved, with the
// fingerprint they approved and the roles they approved. Neither is complete without the other.
// A device the inventory gives a role to needs an approved request for that role, and a device
// with an approved, active request that the inventory does not list holds access the desired
// state does not describe.
//
// Check compares the two and reports. It reads no store and changes nothing: the caller hands it
// the records of one state of the store, which enrollment.ReadCurrent reads, and the records
// have to be ones the enrollment lifecycle could have written.
package reconcile

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/wmqfl861/MRSN861/internal/enrollment"
	"github.com/wmqfl861/MRSN861/internal/inventory"
)

// Kind says what a finding is. The values are stable words a caller can match.
type Kind string

const (
	// NotEnrolled: the inventory gives the device roles, and there is no request for it.
	NotEnrolled Kind = "NOT_ENROLLED"
	// NotActive: the inventory gives the device roles, and no request for it is ACTIVE. A
	// request that is pending, provisioning or ended authorizes nothing. A record in the
	// migration quarantine is audit data and authorizes nothing either.
	NotActive Kind = "NOT_ACTIVE"
	// RoleNotApproved: the device is ACTIVE, but its request did not approve a role the
	// inventory gives it.
	RoleNotApproved Kind = "ROLE_NOT_APPROVED"
	// RoleNotGiven: the device is ACTIVE with a role the inventory does not give it.
	RoleNotGiven Kind = "ROLE_NOT_GIVEN"
	// SeveralActive: more than one request for the device is ACTIVE, so which of them is the
	// device cannot be told. The roles are not compared against either.
	SeveralActive Kind = "SEVERAL_ACTIVE"
	// NotInInventory: a device has an ACTIVE request, and the inventory does not list it.
	NotInInventory Kind = "NOT_IN_INVENTORY"
)

// Finding is one disagreement. It names the device and says what the two records state: the
// role or the count in question. It carries nothing else of an enrollment record, not the ID of
// a request, not a key, a fingerprint, a label or a peer.
type Finding struct {
	Kind    Kind   `json:"kind"`
	Device  string `json:"device"`
	Message string `json:"message"`
}

// Report is the outcome of a check.
type Report struct {
	// Devices is the number of devices the inventory lists.
	Devices int `json:"devices"`
	// Active is the number of requests that are ACTIVE, of devices the inventory lists and of
	// the others alike.
	Active int `json:"active"`
	// Findings is empty when the two agree.
	Findings []Finding `json:"findings"`
}

// Agree reports that the check made no finding.
func (r Report) Agree() bool { return len(r.Findings) == 0 }

// Check compares the inventory with the enrollment records of one state of the store. It fails
// when a record is not one the enrollment lifecycle could have written: the status and the roles
// of such a record are not evidence, and answering from them could report agreement where there
// is none. It also fails without an inventory.
func Check(inv *inventory.Inventory, records []enrollment.Request) (Report, error) {
	if inv == nil {
		return Report{}, errors.New("the inventory is required")
	}
	for _, r := range records {
		if err := enrollment.ValidRecord(r); err != nil {
			return Report{}, fmt.Errorf("the enrollment records are not all records the lifecycle could have written: %w", err)
		}
	}
	report := Report{Findings: []Finding{}}
	byDevice := make(map[string][]enrollment.Request, len(records))
	for _, r := range records {
		byDevice[r.DeviceID] = append(byDevice[r.DeviceID], r)
		if r.Status == enrollment.StatusActive {
			report.Active++
		}
	}
	for _, d := range inv.Devices() {
		report.Devices++
		report.Findings = append(report.Findings, deviceFindings(d, byDevice[d.ID])...)
		delete(byDevice, d.ID)
	}
	// What is left are the devices the inventory does not list.
	for device, rs := range byDevice {
		report.Findings = append(report.Findings, unlistedFindings(device, rs)...)
	}
	// By kind, then device, then message: the order does not depend on the order in which the
	// records list a request's roles or the requests themselves.
	slices.SortFunc(report.Findings, func(a, b Finding) int {
		if c := strings.Compare(string(a.Kind), string(b.Kind)); c != 0 {
			return c
		}
		if c := strings.Compare(a.Device, b.Device); c != 0 {
			return c
		}
		return strings.Compare(a.Message, b.Message)
	})
	return report, nil
}

// deviceFindings compares one device of the inventory with the requests for it. The order of the
// requests is the order of the store, the oldest first, when there is one.
func deviceFindings(d inventory.Device, rs []enrollment.Request) []Finding {
	roles := strings.Join(d.Roles, ", ")
	if len(rs) == 0 {
		return []Finding{{NotEnrolled, d.ID, fmt.Sprintf("the inventory gives it %s, and the enrollment store has no request for it", roles)}}
	}
	var active []enrollment.Request
	for _, r := range rs {
		if r.Status == enrollment.StatusActive {
			active = append(active, r)
		}
	}
	switch {
	case len(active) == 0:
		return []Finding{{NotActive, d.ID, fmt.Sprintf("the inventory gives it %s, and no request for it is ACTIVE; the latest one is %s", roles, latestStatus(rs))}}
	case len(active) > 1:
		return []Finding{{SeveralActive, d.ID, fmt.Sprintf("ACTIVE requests for it: %d; which one is the device cannot be told", len(active))}}
	}
	approved := active[0].ApprovedRoles
	var findings []Finding
	for _, role := range d.Roles {
		if !slices.Contains(approved, role) {
			findings = append(findings, Finding{RoleNotApproved, d.ID, fmt.Sprintf("the inventory gives it %s, and its ACTIVE request did not approve that role", role)})
		}
	}
	for _, role := range approved {
		if !slices.Contains(d.Roles, role) {
			findings = append(findings, Finding{RoleNotGiven, d.ID, fmt.Sprintf("its ACTIVE request approved %s for it, and the inventory does not give it that role", role)})
		}
	}
	return findings
}

// latestStatus is the status of the request that was issued last. The store lists its requests
// oldest first; a caller that lists them in another order gives the last of its list.
func latestStatus(rs []enrollment.Request) enrollment.Status {
	return rs[len(rs)-1].Status
}

// unlistedFindings reports a device that has ACTIVE requests and that the inventory does not
// list. It is reported once. A device with no ACTIVE request has no local authorization, and is
// not reported: that says nothing about whether the substrate resources it once had are gone.
func unlistedFindings(device string, rs []enrollment.Request) []Finding {
	active := 0
	for _, r := range rs {
		if r.Status == enrollment.StatusActive {
			active++
		}
	}
	if active == 0 {
		return nil
	}
	return []Finding{{NotInInventory, device, fmt.Sprintf("ACTIVE requests for it: %d; the inventory does not list it", active)}}
}
