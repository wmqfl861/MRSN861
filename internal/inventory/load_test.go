package inventory

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A command that takes the paths of the inventory and of the region registry reads them the
// same way. An error names the file and says whether it could not be read, could not be parsed,
// or is not valid.
func TestLoadFiles(t *testing.T) {
	inv, err := LoadFiles("../../examples/inventory.json", "../../configs/regions.json")
	if err != nil {
		t.Fatalf("LoadFiles: %v", err)
	}
	var ids []string
	for _, d := range inv.Devices() {
		ids = append(ids, d.ID)
	}
	if want := []string{"cn-server-01", "hk-egress-01", "hk-egress-02", "hk-server-02"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("devices: got %v, want %v", ids, want)
	}

	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	registry := "../../configs/regions.json"
	missing := filepath.Join(dir, "missing.json")
	cases := map[string]struct {
		inventory, regions string
		wantErr            string
	}{
		"the inventory cannot be read":     {missing, registry, "read " + missing + ":"},
		"the inventory is not an object":   {write("array.json", `[]`), registry, "parse "},
		"the inventory has two keys alike": {write("twice.json", `{"version":1,"version":1}`), registry, "parse " + filepath.Join(dir, "twice.json") + ": decode inventory: duplicate key"},
		"the inventory is not valid":       {write("region.json", `{"version":1,"devices":[{"id":"d","region":"NOWHERE","roles":["PEER"]}]}`), registry, "invalid inventory " + filepath.Join(dir, "region.json") + ": device \"d\": region \"NOWHERE\" is not in the region registry"},
		"the registry cannot be read":      {"../../examples/inventory.json", missing, "read " + missing + ":"},
		"the registry is not valid":        {"../../examples/inventory.json", write("regions.json", `{"version":1,"regions":[]}`), "parse " + filepath.Join(dir, "regions.json") + ": region registry must contain at least one region"},
		"the inventory path is blank":      {"  ", registry, "read   : open"},
		"the registry path is blank":       {"../../examples/inventory.json", "", "read : open"},
	}
	for name, tc := range cases {
		if inv, err := LoadFiles(tc.inventory, tc.regions); err == nil || inv != nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: want an error containing %q and no inventory, got %+v, %v", name, tc.wantErr, inv, err)
		}
	}
}
