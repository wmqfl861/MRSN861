package netbird

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// PinnedVersion is the NetBird release MRSN is built and verified against (ADR-000).
const PinnedVersion = "0.84.1"

const (
	allGroupName      = "All"
	defaultPolicyName = "Default"
)

// CheckStatus is the outcome of one health check.
type CheckStatus string

const (
	CheckPass    CheckStatus = "pass"
	CheckFail    CheckStatus = "fail"
	CheckUnknown CheckStatus = "unknown"
)

// Check is one verified property of the NetBird instance.
type Check struct {
	Name   string      `json:"name"`
	Status CheckStatus `json:"status"`
	Detail string      `json:"detail"`
}

// HealthReport is the result of CheckHealth. OK is true only when every check passed; a
// check that could not be evaluated keeps it false.
type HealthReport struct {
	CheckedAt     time.Time `json:"checked_at"`
	BaseURL       string    `json:"base_url"`
	PinnedVersion string    `json:"pinned_version"`
	OK            bool      `json:"ok"`
	Checks        []Check   `json:"checks"`
}

// InstanceVersionInfo is the response of GET /api/instance/version.
type InstanceVersionInfo struct {
	ManagementCurrentVersion string `json:"management_current_version"`
}

// CheckHealth verifies that the instance is in the state MRSN relies on. NetBird puts
// every peer into the All group and creates a Default policy that lets All reach All, so a
// new account lets every peer reach every other peer. The checks are:
//
//	pinned_server_version   the management server runs PinnedVersion
//	no_default_policy       no policy is named Default
//	all_group_unreferenced  no policy rule references All as a source, destination, or SSH authorization group
//	no_setup_keys           no setup key exists
//
// Every call only reads. A check that cannot be evaluated, for example because the token
// belongs to a user who may not list policies, is reported as unknown, never as pass.
func (c *Client) CheckHealth(ctx context.Context) HealthReport {
	ctx = directRead(ctx)
	version := c.versionCheck(ctx)
	groups, groupsErr := c.ListGroups(ctx)
	policies, policiesErr := c.readPolicies(ctx)
	policyValidationErr := policiesErr
	if policyValidationErr == nil {
		policyValidationErr = validatePolicies(policies)
	}
	keys, keysErr := c.ListSetupKeys(ctx)
	report := HealthReport{
		CheckedAt:     time.Now().UTC(),
		BaseURL:       urlOrigin(c.base),
		PinnedVersion: PinnedVersion,
		Checks: []Check{
			version,
			noDefaultPolicyCheck(policies, policyValidationErr),
			allGroupUnreferencedCheck(groups, groupsErr, policies, policyValidationErr),
			noSetupKeysCheck(keys, keysErr),
		},
	}
	report.OK = true
	for _, check := range report.Checks {
		if check.Status != CheckPass {
			report.OK = false
		}
	}
	return report
}

// versionCheck reads GET /api/instance/version. Before the first answer of each hour the
// server asks pkgs.netbird.io and api.github.com for the latest release, so the call can
// take a few seconds on a server without Internet access.
func (c *Client) versionCheck(ctx context.Context) Check {
	const name = "pinned_server_version"
	var info InstanceVersionInfo
	if err := c.do(ctx, http.MethodGet, "/api/instance/version", nil, &info); err != nil {
		return Check{Name: name, Status: CheckUnknown, Detail: "cannot read the server version: " + err.Error()}
	}
	// Release builds report the number without the "v" that some builds add.
	version := strings.TrimPrefix(strings.TrimSpace(info.ManagementCurrentVersion), "v")
	switch {
	case version == "":
		return Check{Name: name, Status: CheckUnknown, Detail: "the server did not report its version"}
	case version != PinnedVersion:
		return Check{Name: name, Status: CheckFail, Detail: "management server does not report the pinned version " + PinnedVersion}
	}
	return Check{Name: name, Status: CheckPass, Detail: "management server runs the pinned version " + PinnedVersion}
}

func noDefaultPolicyCheck(policies []Policy, err error) Check {
	const name = "no_default_policy"
	if err != nil {
		return unknownCheck(name, "policies", err)
	}
	for _, policy := range policies {
		// Switched off or not: the policy exists and can be switched back on.
		if policy.Name == defaultPolicyName {
			return Check{Name: name, Status: CheckFail, Detail: "a policy named Default exists"}
		}
	}
	return Check{Name: name, Status: CheckPass, Detail: fmt.Sprintf("no policy is named Default (%d policies checked)", len(policies))}
}

func allGroupUnreferencedCheck(groups []Group, groupsErr error, policies []Policy, policiesErr error) Check {
	const name = "all_group_unreferenced"
	if groupsErr != nil {
		return unknownCheck(name, "groups", groupsErr)
	}
	if policies == nil && policiesErr != nil {
		return unknownCheck(name, "policies", policiesErr)
	}
	groupNames := make(map[string]string, len(groups))
	hasAll := false
	for _, group := range groups {
		groupNames[group.ID] = group.Name
		// An IdP-issued group name may duplicate All; compare all corresponding IDs.
		hasAll = hasAll || group.Name == allGroupName
	}
	if !hasAll {
		return Check{Name: name, Status: CheckUnknown, Detail: "no group is named All. NetBird does not allow removing that group, so the account or the token is not the expected one"}
	}
	inconsistent := false
	for _, policy := range policies {
		if !usablePolicyIdentity(policy) {
			continue // Validation already made this inventory inconclusive.
		}
		for _, rule := range policy.Rules {
			if !resourceID.MatchString(rule.ID) {
				continue
			}
			for _, side := range [][]GroupMinimum{rule.Sources, rule.Destinations} {
				for _, ref := range side {
					groupName, ok := groupNames[ref.ID]
					// A switched-off reference is still one edit away from granting access.
					if ok && groupName == allGroupName {
						return Check{Name: name, Status: CheckFail, Detail: "a policy rule references the All group as a source or destination"}
					}
					inconsistent = inconsistent || !ok || ref.Name != groupName
				}
			}
			if rule.Protocol == netbirdSSHProtocol {
				// The map values are local usernames, not group references.
				for id := range rule.AuthorizedGroups {
					groupName, ok := groupNames[id]
					if ok && groupName == allGroupName {
						return Check{Name: name, Status: CheckFail, Detail: "a NetBird SSH policy rule references the All group in SSH authorization"}
					}
					inconsistent = inconsistent || !ok
				}
			}
		}
	}
	if policiesErr != nil {
		return unknownCheck(name, "policies", policiesErr)
	}
	if inconsistent {
		return Check{Name: name, Status: CheckUnknown, Detail: "policy group references could not be reconciled with the group inventory"}
	}
	return Check{Name: name, Status: CheckPass, Detail: "no policy rule references the All group"}
}

// noSetupKeysCheck treats every setup key as a leftover. A valid one registers a peer
// into its auto groups without MRSN's approval; the others are left to be removed.
func noSetupKeysCheck(keys []SetupKey, err error) Check {
	const name = "no_setup_keys"
	if err != nil {
		return unknownCheck(name, "setup keys", err)
	}
	if len(keys) == 0 {
		return Check{Name: name, Status: CheckPass, Detail: "no setup keys exist"}
	}
	return Check{Name: name, Status: CheckFail, Detail: fmt.Sprintf("%d setup keys exist; review the inventory in NetBird", len(keys))}
}

func unknownCheck(name, resource string, err error) Check {
	return Check{Name: name, Status: CheckUnknown, Detail: fmt.Sprintf("cannot list %s: %v", resource, err)}
}
