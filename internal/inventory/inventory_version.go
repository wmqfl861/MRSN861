package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/wmqfl861/MRSN861/internal/policy"
)

// content is everything an inventory states, in the form it keeps it: normalized, and with lists
// in their canonical order. The version is computed from it.
type content struct {
	Inventory   policy.Inventory
	Constraints map[string]Egress
	Roles       map[string][]string
	SetVersions map[string]int
}

// contentVersion identifies the content of an inventory: the SHA-256 digest of everything it
// states. Two inventories with the same version answer the same, whatever the spelling of their
// files. A grant, a membership, a role, a destination, a confirmation, a version of a set or a
// constraint of a gateway changes it. encoding/json writes map keys in sorted order, so the
// digest does not depend on the order in which anything was listed.
func contentVersion(view *policy.Inventory, constraints map[string]Egress, roles map[string][]string, setVersions map[string]int) (string, error) {
	b, err := json.Marshal(content{Inventory: *view, Constraints: constraints, Roles: roles, SetVersions: setVersions})
	if err != nil {
		return "", fmt.Errorf("encode the content of the inventory: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
