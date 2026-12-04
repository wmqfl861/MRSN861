package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/wmqfl861/MRSN861/internal/policy"
	"github.com/wmqfl861/MRSN861/internal/regions"
)

const usage = `usage: mrsn-policy-check validate [--inventory inventory.json --regions regions.json] <policy.json>
       mrsn-policy-check eval [--inventory inventory.json --regions regions.json] <policy.json> <context.json> <destination.json>
Flags come before the files. --inventory requires --regions: region codes come from the region registry.`

// noInventoryNotice is the one line the non-strict mode adds to stderr, so that a permissive
// compile never passes for a checked one.
const noInventoryNotice = "no inventory was supplied: unknown scope IDs are not checked; pass --inventory inventory.json --regions regions.json to check them"

// inventoryFile is the inventory as this command reads it: the known groups and devices, and the
// devices with an approved EGRESS role. Region codes are not part of it; the region registry is
// their only source.
type inventoryFile struct {
	Version        int      `json:"version"`
	Groups         []string `json:"groups"`
	Devices        []string `json:"devices"`
	EgressGateways []string `json:"egress_gateways"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func fail(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, format+"\n", args...)
	return 2
}

// rejectDuplicateKeys fails on the first repeated key of any object. encoding/json keeps the last
// value silently, so "effect":"deny","effect":"allow" would otherwise read as allow.
func rejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func(path string) error
	walk = func(path string) error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			var keys []string
			for dec.More() {
				tok, err := dec.Token()
				if err != nil {
					return err
				}
				key := tok.(string)
				for _, prior := range keys {
					if prior == key {
						return fmt.Errorf("duplicate key %q in %s", key, path)
					}
					// Field names are matched case-insensitively: "Effect" overwrites "effect" just the same.
					if strings.EqualFold(prior, key) {
						return fmt.Errorf("key %q in %s differs only by case from %q", key, path, prior)
					}
				}
				keys = append(keys, key)
				if err := walk(path + "." + key); err != nil {
					return err
				}
			}
		case '[':
			for i := 0; dec.More(); i++ {
				if err := walk(fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token() // the closing brace or bracket
		return err
	}
	return walk("$")
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := rejectDuplicateKeys(b); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("parse %s: expected exactly one JSON value", path)
	}
	return nil
}

// loadInventory returns nil when no inventory was requested, which keeps the non-strict compile.
func loadInventory(inventoryPath, regionsPath string) (*policy.Inventory, error) {
	if inventoryPath == "" {
		if regionsPath != "" {
			return nil, errors.New("--regions is only used together with --inventory")
		}
		return nil, nil
	}
	// Without the registry nothing would know which region codes exist, and a misspelled region
	// scope would compile into a rule that never matches.
	if regionsPath == "" {
		return nil, errors.New("--inventory requires --regions: without the region registry, region scopes would go unchecked")
	}
	var f inventoryFile
	if err := readJSON(inventoryPath, &f); err != nil {
		return nil, err
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("unsupported inventory version %d in %s", f.Version, inventoryPath)
	}
	b, err := os.ReadFile(regionsPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", regionsPath, err)
	}
	if err := rejectDuplicateKeys(b); err != nil {
		return nil, fmt.Errorf("parse %s: %w", regionsPath, err)
	}
	registry, err := regions.Load(b)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", regionsPath, err)
	}
	inv := &policy.Inventory{Groups: f.Groups, Devices: f.Devices, EgressGateways: f.EgressGateways}
	for _, r := range registry.List() {
		inv.Regions = append(inv.Regions, r.Code)
	}
	return inv, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage) }
	inventoryPath := fs.String("inventory", "", "inventory file: known groups and devices, and devices with an approved EGRESS role")
	regionsPath := fs.String("regions", "", "region registry file; required together with -inventory")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	inv, err := loadInventory(*inventoryPath, *regionsPath)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	cmd, files := args[0], fs.Args()
	var want int
	switch cmd {
	case "validate":
		want = 1
	case "eval":
		want = 3
	default:
		return fail(stderr, "unknown command %q", cmd)
	}
	if len(files) != want {
		if cmd == "eval" && len(files) < want {
			return fail(stderr, "eval requires context.json and destination.json")
		}
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var p policy.Policy
	if err := readJSON(files[0], &p); err != nil {
		return fail(stderr, "%v", err)
	}
	compiled, err := policy.Compile(p)
	if inv != nil {
		compiled, err = policy.CompileWithInventory(p, inv)
	} else {
		// Printed when the command ends: once, after the result or the error, never on stdout.
		defer fmt.Fprintln(stderr, noInventoryNotice)
	}
	if err != nil {
		return fail(stderr, "invalid policy: %v", err)
	}
	switch cmd {
	case "validate":
		fmt.Fprintln(stdout, "policy valid")
	case "eval":
		var c policy.Context
		var d policy.Destination
		if err := readJSON(files[1], &c); err != nil {
			return fail(stderr, "%v", err)
		}
		// An unknown device, region or group would fall back to the broader scopes and still get a decision.
		if inv != nil {
			if err := inv.CheckContext(c); err != nil {
				return fail(stderr, "invalid context: %v", err)
			}
		}
		if err := readJSON(files[2], &d); err != nil {
			return fail(stderr, "%v", err)
		}
		decision, err := compiled.Evaluate(c, d)
		if err != nil {
			return fail(stderr, "evaluation failed: %v", err)
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(decision); err != nil {
			return fail(stderr, "encode result: %v", err)
		}
	}
	return 0
}
