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
	// maxListedItems keeps a failure detail readable when an account has many leftovers.
	maxListedItems = 5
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
//	all_group_unreferenced  no policy rule uses the All group as a source or destination
//	no_setup_keys           no setup key exists
//
// Every call only reads. A check that cannot be evaluated, for example because the token
// belongs to a user who may not list policies, is reported as unknown, never as pass.
func (c *Client) CheckHealth(ctx context.Context) HealthReport {
	version := c.versionCheck(ctx)
	groups, groupsErr := c.ListGroups(ctx)
	policies, policiesErr := c.ListPolicies(ctx)
	keys, keysErr := c.ListSetupKeys(ctx)
	report := HealthReport{
		CheckedAt:     time.Now().UTC(),
		BaseURL:       c.base.String(),
		PinnedVersion: PinnedVersion,
		Checks: []Check{
			version,
			noDefaultPolicyCheck(policies, policiesErr),
			allGroupUnreferencedCheck(groups, groupsErr, policies, policiesErr),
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
		return Check{Name: name, Status: CheckFail, Detail: fmt.Sprintf("management server runs %s, not the pinned version %s", info.ManagementCurrentVersion, PinnedVersion)}
	}
	return Check{Name: name, Status: CheckPass, Detail: "management server runs the pinned version " + PinnedVersion}
}

func noDefaultPolicyCheck(policies []Policy, err error) Check {
	const name = "no_default_policy"
	if err != nil {
		return unknownCheck(name, "policies", err)
	}
	var found []string
	for _, policy := range policies {
		// Switched off or not: the policy exists and can be switched back on.
		if policy.Name == defaultPolicyName {
			found = append(found, fmt.Sprintf("%s (id %s, enabled=%t)", policy.Name, policy.ID, policy.Enabled))
		}
	}
	if len(found) > 0 {
		return Check{Name: name, Status: CheckFail, Detail: "a policy named Default exists: " + listItems(found)}
	}
	return Check{Name: name, Status: CheckPass, Detail: fmt.Sprintf("no policy is named Default (%d policies checked)", len(policies))}
}

func allGroupUnreferencedCheck(groups []Group, groupsErr error, policies []Policy, policiesErr error) Check {
	const name = "all_group_unreferenced"
	if groupsErr != nil {
		return unknownCheck(name, "groups", groupsErr)
	}
	if policiesErr != nil {
		return unknownCheck(name, "policies", policiesErr)
	}
	var allIDs []string
	for _, group := range groups {
		// Groups issued by an IdP may repeat the name; each of them grants every member.
		if group.Name == allGroupName {
			allIDs = append(allIDs, group.ID)
		}
	}
	if len(allIDs) == 0 {
		return Check{Name: name, Status: CheckUnknown, Detail: "no group is named All. NetBird does not allow removing that group, so the account or the token is not the expected one"}
	}
	var references []string
	for _, policy := range policies {
		for _, rule := range policy.Rules {
			// A switched-off reference is still one edit away from granting all-to-all.
			if referencesAny(rule.Sources, allIDs) || referencesAny(rule.Destinations, allIDs) {
				references = append(references, fmt.Sprintf("policy %s (id %s, enabled=%t) rule %s (enabled=%t)", policy.Name, policy.ID, policy.Enabled, rule.Name, rule.Enabled))
			}
		}
	}
	if len(references) > 0 {
		return Check{Name: name, Status: CheckFail, Detail: "policy rules reference the All group: " + listItems(references)}
	}
	return Check{Name: name, Status: CheckPass, Detail: "no policy rule references the All group"}
}

func referencesAny(groups []GroupMinimum, ids []string) bool {
	for _, group := range groups {
		for _, id := range ids {
			if group.ID == id {
				return true
			}
		}
	}
	return false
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
	found := make([]string, 0, len(keys))
	for _, key := range keys {
		// The key field is left out, masked or not.
		found = append(found, fmt.Sprintf("id %s (%s, %s, %s, expires %s)", key.ID, key.Name, key.Type, key.State, key.Expires.Format(time.RFC3339)))
	}
	return Check{Name: name, Status: CheckFail, Detail: fmt.Sprintf("%d setup keys exist: %s", len(keys), listItems(found))}
}

func unknownCheck(name, resource string, err error) Check {
	return Check{Name: name, Status: CheckUnknown, Detail: fmt.Sprintf("cannot list %s: %v", resource, err)}
}

// listItems joins the first items of a failure report and counts the rest.
func listItems(items []string) string {
	if len(items) > maxListedItems {
		return fmt.Sprintf("%s; and %d more", strings.Join(items[:maxListedItems], "; "), len(items)-maxListedItems)
	}
	return strings.Join(items, "; ")
}
