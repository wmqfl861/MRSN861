package policy

import "testing"

// The strict compile keeps the version of the inventory it was compiled against, so that a
// decision can later be bound to the same version. The permissive compile has none, and neither
// has a policy compiled against an inventory built by hand.
func TestCompiledKeepsTheInventoryVersion(t *testing.T) {
	inv := testInventory()
	inv.Version = "inventory-version-1"
	compiled, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}}, inv)
	if err != nil {
		t.Fatal(err)
	}
	if compiled.InventoryVersion() != "inventory-version-1" {
		t.Errorf("the compiled policy must keep the version of its inventory, got %q", compiled.InventoryVersion())
	}
	// Changing the caller's inventory afterwards does not change it.
	inv.Version = "inventory-version-2"
	if compiled.InventoryVersion() != "inventory-version-1" {
		t.Errorf("the compiled policy keeps its own copy, got %q", compiled.InventoryVersion())
	}
	permissive, err := Compile(Policy{Version: 1, Default: Action{Kind: "deny"}})
	if err != nil {
		t.Fatal(err)
	}
	if permissive.InventoryVersion() != "" {
		t.Errorf("a permissive compile has no inventory version, got %q", permissive.InventoryVersion())
	}
	handBuilt, err := CompileWithInventory(Policy{Version: 1, Default: Action{Kind: "deny"}}, testInventory())
	if err != nil {
		t.Fatal(err)
	}
	if handBuilt.InventoryVersion() != "" {
		t.Errorf("an inventory built by hand has no version, got %q", handBuilt.InventoryVersion())
	}
}
