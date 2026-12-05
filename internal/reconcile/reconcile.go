// Package reconcile checks that the inventory and the enrollment records agree.
//
// The inventory is the desired state: which devices exist and which roles each holds. The
// enrollment records are the evidence: for each device, the request the owner approved, with the
// fingerprint they approved and the roles they approved. Neither is complete without the other.
// A device the inventory gives a role to needs an approved request for that role, and a device
// with an approved, active request that the inventory does not list holds access the desired
// state does not describe.
//
// The check reads both and reports. It changes nothing: not the inventory, not the store, not
// the substrate.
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
	// NotEnrolled: the inventory gives the device roles, and the store has no request for it.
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

// Finding is one disagreement. It names the device and says what the two records state. It
// carries no part of an enrollment record.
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

// Check compares the inventory with every request of the store. It fails when the store cannot
// be read completely: a check that passed on the part it could read would be a false assurance.
// A store that changes while it is read gives a report of a moment in between; List reads one
// request at a time.
func Check(inv *inventory.Inventory, store enrollment.Lister) (Report, error) {
	if inv == nil {
		return Report{}, errors.New("the inventory is required")
	}
	if store == nil {
		return Report{}, errors.New("the enrollment store is required")
	}
	requests, err := store.List()
	if err != nil {
		return Report{}, fmt.Errorf("read the enrollment records: %w", err)
	}
	report := Report{Findings: []Finding{}}
	byDevice := make(map[string][]enrollment.Request, len(requests))
	for _, r := range requests {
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
	// store lists a request's roles or its requests.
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

// deviceFindings compares one device of the inventory with the requests for it, which are in
// the order of the store: the oldest first.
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
		latest := rs[len(rs)-1]
		return []Finding{{NotActive, d.ID, fmt.Sprintf("the inventory gives it %s, and no request for it is ACTIVE; the latest one is %s", roles, latest.Status)}}
	case len(active) > 1:
		return []Finding{{SeveralActive, d.ID, fmt.Sprintf("ACTIVE requests for it: %d; which one is the device cannot be told", len(active))}}
	}
	request := active[0]
	approved := "no role"
	if len(request.ApprovedRoles) > 0 {
		approved = strings.Join(request.ApprovedRoles, ", ")
	}
	var findings []Finding
	for _, role := range d.Roles {
		if !slices.Contains(request.ApprovedRoles, role) {
			findings = append(findings, Finding{RoleNotApproved, d.ID, fmt.Sprintf("the inventory gives it %s, and the ACTIVE request %s approved %s", role, request.ID, approved)})
		}
	}
	for _, role := range request.ApprovedRoles {
		if !slices.Contains(d.Roles, role) {
			findings = append(findings, Finding{RoleNotGiven, d.ID, fmt.Sprintf("the ACTIVE request %s approved %s for it, and the inventory does not give it that role", request.ID, role)})
		}
	}
	return findings
}

// unlistedFindings reports a device that has ACTIVE requests and that the inventory does not
// list. It is reported once. A device whose requests all ended holds nothing, and is not
// reported.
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
