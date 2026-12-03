package firewall

import (
	"encoding/json"
	"testing"
)

func TestReview_PlanAsReviewersSeeIt(t *testing.T) {
	p, err := BuildMigrationPlan(host(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(struct {
		FirewallObject string           `json:"firewall_object"`
		AddRules       []Rule           `json:"add_rules"`
		Disable        []string         `json:"disable_existing_rule_ids"`
		Rollback       []RollbackAction `json:"rollback_actions"`
	}{p.FirewallObject, p.AddRules, p.DisableExistingRuleIDs, p.RollbackActions}, "", "  ")
	t.Logf("\n%s", b)
	full, _ := json.Marshal(p)
	var raw map[string]any
	_ = json.Unmarshal(full, &raw)
	t.Logf("rollback_after as serialized: %v", raw["rollback_after"])

	first := p.AddRules[0]
	if first.Protocol == "" && first.Port == 0 {
		t.Errorf("rule %q allows every protocol and port from the overlay CIDRs; the per-port rules after it are redundant", first.Name)
	}
	for _, r := range p.AddRules {
		if r.Action != "ALLOW" {
			return
		}
	}
	t.Errorf("the plan contains only ALLOW rules; on Linux nothing in it closes the public port except disabling rules owned by someone else")
}

func TestReview_IPv4OnlyOverlayAccepted(t *testing.T) {
	h := host()
	h.OverlayCIDRs = []string{"100.96.0.0/16"}
	_, err := BuildMigrationPlan(h, Options{})
	t.Logf("plan with an IPv4-only overlay CIDR list: err=%v", err)
}

func TestReview_LinuxAndWindowsGetTheSameModel(t *testing.T) {
	l, _ := BuildMigrationPlan(host(), Options{})
	h := host()
	h.Platform = WindowsFirewall
	w, _ := BuildMigrationPlan(h, Options{})
	t.Logf("linux: object=%q disable=%v ; windows: object=%q disable=%v", l.FirewallObject, l.DisableExistingRuleIDs, w.FirewallObject, w.DisableExistingRuleIDs)
}
