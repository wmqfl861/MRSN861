package inventory

import (
	"fmt"
	"os"

	"github.com/wmqfl861/MRSN861/internal/regions"
)

// LoadFiles reads the inventory document at inventoryPath and the region registry at regionsPath,
// and validates the one against the other. It is for a command that takes the two paths. An
// error names the file and says whether it could not be read, could not be parsed, or is not
// valid; nothing of either file is kept beyond the inventory it returns.
func LoadFiles(inventoryPath, regionsPath string) (*Inventory, error) {
	data, err := os.ReadFile(inventoryPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", inventoryPath, err)
	}
	f, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", inventoryPath, err)
	}
	b, err := os.ReadFile(regionsPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", regionsPath, err)
	}
	registry, err := regions.Load(b)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", regionsPath, err)
	}
	inv, err := New(f, registry)
	if err != nil {
		return nil, fmt.Errorf("invalid inventory %s: %w", inventoryPath, err)
	}
	return inv, nil
}
