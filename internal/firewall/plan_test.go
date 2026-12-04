package firewall

import (
	"strings"
	"testing"
	"time"
)

func host() Host {
	return Host{ID: "cn-01", Platform: LinuxNFT, OverlayInterface: "wt0", OverlayCIDRs: []string{"100.96.0.0/16", "fd00:1234::/64"}, ManagementPorts: []PortProtocol{{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 3389}}, ExistingPublicManagementRuleIDs: []string{"public-ssh", "public-rdp"}, OverlayConnectivityVerified: true, ConsoleRecoveryVerified: true}
}
func TestBuildPlanIsNonMutatingAndHasRollback(t *testing.T) {
	p, e := BuildMigrationPlan(host(), Options{})
	if e != nil {
		t.Fatal(e)
	}
	if p.ApplyEnabled || !p.RequiresManualApproval || p.Stage != "STAGED_MIGRATION_PLAN_ONLY" {
		t.Fatalf("%+v", p)
	}
	if len(p.AddRules) != 3 || len(p.DisableExistingRuleIDs) != 2 || len(p.RollbackActions) != 3 {
		t.Fatalf("%+v", p)
	}
	if p.RollbackAfter != 5*time.Minute {
		t.Fatalf("%s", p.RollbackAfter)
	}
}
func TestRefuseWithoutVerifiedOverlay(t *testing.T) {
	h := host()
	h.OverlayConnectivityVerified = false
	if _, e := BuildMigrationPlan(h, Options{}); e == nil || !strings.Contains(e.Error(), "overlay") {
		t.Fatalf("%v", e)
	}
}
func TestRefuseWithoutConsoleRecovery(t *testing.T) {
	h := host()
	h.ConsoleRecoveryVerified = false
	if _, e := BuildMigrationPlan(h, Options{}); e == nil || !strings.Contains(e.Error(), "console") {
		t.Fatalf("%v", e)
	}
}
func TestRequireExactExistingRuleIDs(t *testing.T) {
	h := host()
	h.ExistingPublicManagementRuleIDs = nil
	if _, e := BuildMigrationPlan(h, Options{}); e == nil {
		t.Fatal("expected missing existing rules rejected")
	}
}
func TestRejectInvalidCIDRAndPort(t *testing.T) {
	h := host()
	h.OverlayCIDRs = []string{"bad"}
	if _, e := BuildMigrationPlan(h, Options{}); e == nil {
		t.Fatal("bad CIDR accepted")
	}
	h = host()
	h.ManagementPorts = []PortProtocol{{Protocol: "tcp", Port: 0}}
	if _, e := BuildMigrationPlan(h, Options{}); e == nil {
		t.Fatal("zero port accepted")
	}
}
func TestWindowsUsesNamedRuleGroup(t *testing.T) {
	h := host()
	h.Platform = WindowsFirewall
	p, e := BuildMigrationPlan(h, Options{RollbackAfter: 10 * time.Minute})
	if e != nil {
		t.Fatal(e)
	}
	if p.FirewallObject != "MRSN Managed Rules" {
		t.Fatal(p.FirewallObject)
	}
}
func TestRollbackBounds(t *testing.T) {
	if _, e := BuildMigrationPlan(host(), Options{RollbackAfter: time.Minute}); e == nil {
		t.Fatal("too short rollback accepted")
	}
}
func TestDuplicateExistingRuleRejected(t *testing.T) {
	h := host()
	h.ExistingPublicManagementRuleIDs = []string{"same", "same"}
	if _, e := BuildMigrationPlan(h, Options{}); e == nil {
		t.Fatal("duplicate rule IDs accepted")
	}
}
