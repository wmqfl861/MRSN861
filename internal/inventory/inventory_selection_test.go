package inventory

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wmqfl861/MRSN861/internal/egress"
	"github.com/wmqfl861/MRSN861/internal/policy"
)

// The primary and the backup of a policy action are a FIXED selection. SelectionRequest is the
// one place where an action becomes a selector request, and it is what the compiler's check of a
// rule relies on: a gateway of the rule is not a device that can use it, because the selector
// refuses a FIXED request whose source is one of the configured gateways.
func TestSelectionRequestBindsAnActionToAFixedSelection(t *testing.T) {
	inv := egressInventory(t)
	d := policy.Decision{
		Action:         policy.Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: "hk-egress-02", FailureMode: "FAIL_OPEN", IPv6Mode: "TUNNEL"},
		RuleIDs:        []string{"r"},
		DestinationSet: "docs",
	}
	req, err := inv.SelectionRequest(d, "hk-server-02")
	if err != nil {
		t.Fatalf("SelectionRequest: %v", err)
	}
	if req.Mode != egress.ModeFixed || req.SourceDevice != "hk-server-02" || req.PrimaryGateway != "hk-egress-01" || !reflect.DeepEqual(req.BackupGateways, []string{"hk-egress-02"}) {
		t.Errorf("the action's gateways are the configured list of a FIXED selection: %+v", req)
	}
	if req.Destination != "docs" || req.FailureMode != egress.FailOpen || req.IPv6Mode != egress.IPv6Tunnel {
		t.Errorf("the tag and the modes come from the decision: %+v", req)
	}
	if !reflect.DeepEqual(req.GatewayAuthorizations, inv.Authorizations()) {
		t.Errorf("the request carries the grants of the fleet: %+v", req.GatewayAuthorizations)
	}
	// The candidates are the configured gateways in the state the inventory defines, and they
	// carry no observation: no clock, no measurement, no health.
	var ids []string
	for _, c := range req.Candidates {
		ids = append(ids, c.ID)
		if c.MeasuredAt != (time.Time{}) || c.Healthy || c.Reachable {
			t.Errorf("candidate %s carries an observation the inventory does not have: %+v", c.ID, c)
		}
	}
	if !reflect.DeepEqual(ids, []string{"hk-egress-01", "hk-egress-02"}) || req.Now != (time.Time{}) {
		t.Errorf("candidates %v, now %v", ids, req.Now)
	}
	// The selector refuses the request until the device adds what only it knows.
	if _, err := egress.Select(req); !errors.Is(err, egress.ErrInvalidRequest) {
		t.Errorf("without a clock the selector must refuse the request, got %v", err)
	}
	// With the observations of the device it selects. hk-egress-02 is disabled in the inventory.
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	req.Now = now
	for j := range req.Candidates {
		req.Candidates[j].Healthy, req.Candidates[j].Reachable = true, true
		req.Candidates[j].MeasuredAt, req.Candidates[j].LatencyMS = now, 10
	}
	got, err := egress.Select(req)
	if err != nil || got.GatewayID != "hk-egress-01" {
		t.Errorf("with observations: want hk-egress-01, got %+v, %v", got, err)
	}
	// The request shares nothing with the inventory.
	req.GatewayAuthorizations["hk-server-02"]["hk-egress-01"] = false
	req.Candidates[0].AllowedDestinations[0] = "changed"
	if again := inv.Authorizations(); !again["hk-server-02"]["hk-egress-01"] {
		t.Errorf("changing the request changed the inventory: %+v", again)
	}
	if c, _ := inv.GatewayCandidate("hk-egress-01"); c.AllowedDestinations[0] != "corp" {
		t.Errorf("changing the request's candidates changed the inventory: %+v", c)
	}
}

// A decision that cannot be carried by a gateway is refused here, not left for the selector to
// reject with a request error.
func TestSelectionRequestRefusesWhatItCannotBind(t *testing.T) {
	inv := egressInventory(t)
	cases := map[string]struct {
		decision policy.Decision
		wantErr  string
	}{
		"a rule with explicit matchers":                       {policy.Decision{Action: policy.Action{Kind: "egress", Gateway: "hk-egress-01"}, RuleIDs: []string{"r"}}, "names no destination set"},
		"a direct decision":                                   {policy.Decision{Action: policy.Action{Kind: "direct"}, Reason: "policy default"}, "is not an egress decision"},
		"a deny decision":                                     {policy.Decision{Action: policy.Action{Kind: "deny"}, RuleIDs: []string{"r"}}, "is not an egress decision"},
		"a gateway the inventory does not define as one":      {policy.Decision{Action: policy.Action{Kind: "egress", Gateway: "hk-server-02"}, DestinationSet: "docs"}, `"hk-server-02" is not an egress gateway`},
		"a backup the inventory does not define as a gateway": {policy.Decision{Action: policy.Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: "hk-server-02"}, DestinationSet: "docs"}, `"hk-server-02" is not an egress gateway`},
	}
	for name, tc := range cases {
		if _, err := inv.SelectionRequest(tc.decision, "hk-server-02"); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.wantErr, err)
		}
	}
	// The destination set of the decision has to be one the inventory defines.
	if _, err := inv.SelectionRequest(policy.Decision{Action: policy.Action{Kind: "egress", Gateway: "hk-egress-01"}, DestinationSet: "nope"}, "hk-server-02"); err == nil || !strings.Contains(err.Error(), `destination set "nope" is not in the inventory`) {
		t.Errorf("an unknown destination set: want an error, got %v", err)
	}
}

// The binding and the compiler's check agree. A rule whose backup is granted only to its primary
// gateway is refused by the compiler, and the reason is visible here: through the binding that
// rule is a FIXED selection, and the selector refuses it for the only device granted the backup,
// because that device is one of the configured gateways.
func TestSelectionRequestShowsWhyTheGatewaysOfARuleAreNotItsUsers(t *testing.T) {
	f := parse(t, egressFleet)
	f.EgressGrants = []Grant{{Source: "hk-server-02", Gateway: "hk-egress-01"}, {Source: "hk-egress-01", Gateway: "hk-egress-02"}}
	f.Devices[1].Egress.Enabled = true // hk-egress-01
	f.Devices[2].Egress.Enabled = true // hk-egress-02
	inv, err := New(f, testRegistry(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	d := policy.Decision{Action: policy.Action{Kind: "egress", Gateway: "hk-egress-01", BackupGateway: "hk-egress-02", FailureMode: "FAIL_CLOSED", IPv6Mode: "BLOCK"}, DestinationSet: "corp"}
	// For the ordinary server the primary is reachable; the backup is not granted to it.
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	observe := func(req *egress.Request) {
		req.Now = now
		for j := range req.Candidates {
			req.Candidates[j].Healthy, req.Candidates[j].Reachable = true, true
			req.Candidates[j].MeasuredAt, req.Candidates[j].LatencyMS = now, 10
		}
	}
	req, err := inv.SelectionRequest(d, "hk-server-02")
	if err != nil {
		t.Fatal(err)
	}
	observe(&req)
	req.Candidates[0].Healthy = false // the primary fails: the backup is what matters
	if got, err := egress.Select(req); !errors.Is(err, egress.ErrNoEligibleGateway) {
		t.Errorf("hk-server-02 is not granted the backup: want no eligible gateway, got %+v, %v", got, err)
	}
	// The only device granted the backup is the primary gateway itself, and the selector refuses
	// it as a source of this FIXED selection.
	req, err = inv.SelectionRequest(d, "hk-egress-01")
	if err != nil {
		t.Fatal(err)
	}
	observe(&req)
	if _, err := egress.Select(req); !errors.Is(err, egress.ErrInvalidRequest) || !strings.Contains(err.Error(), `configures the source device "hk-egress-01" as its own gateway`) {
		t.Errorf("the primary gateway as source: want the FIXED request refused, got %v", err)
	}
}
