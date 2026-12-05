// Package policycheck is the command behind `mrsn-policy-check` and `mrsn policy`: it validates
// a JSON routing policy and evaluates it for a context and a destination. It does not modify
// routes or firewalls, call NetBird or proxy traffic.
package policycheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/wmqfl861/MRSN861/internal/inventory"
	"github.com/wmqfl861/MRSN861/internal/policy"
	"github.com/wmqfl861/MRSN861/internal/strictjson"
)

// noInventoryNotice is the one line the non-strict mode adds to stderr, so that a permissive
// compile never passes for a checked one.
const noInventoryNotice = "no inventory was supplied: unknown scope IDs are not checked; pass --inventory inventory.json --regions regions.json to check them"

func fail(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, format+"\n", args...)
	return 2
}

// readDocument reads an input document and checks what decoding into a struct cannot tell: the
// document is one JSON object. JSON null decodes into any struct without an error and leaves it
// zero. A context written as null, by an upstream lookup that found no device, would then be a
// context of no scope and be evaluated as if the device had none.
func readDocument(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if !bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) {
		return nil, fmt.Errorf("parse %s: the document must be a JSON object", path)
	}
	return b, nil
}

func readJSON(path string, v any) error {
	b, err := readDocument(path)
	if err != nil {
		return err
	}
	if err := strictjson.Decode(b, v); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}

// readContext reads the evaluation context. A context contains no null anywhere. Null inside the
// object decodes without an error as well: into a string field as an empty string, and into a
// list of groups as an empty name. A lookup that found no device and wrote null for device_id
// dropped the device from the context without a word, and the evaluation answered from the global
// rules and the default. A scope is left out by leaving its field out.
func readContext(path string) (policy.Context, error) {
	b, err := readDocument(path)
	if err != nil {
		return policy.Context{}, err
	}
	var c policy.Context
	if err := strictjson.Decode(b, &c); err != nil {
		return policy.Context{}, fmt.Errorf("parse %s: %w", path, err)
	}
	// The document has just been decoded, so the token scan reports no syntax error.
	tokens := json.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := tokens.Token()
		if err == io.EOF {
			return c, nil
		}
		if tok == nil {
			return policy.Context{}, fmt.Errorf("parse %s: the context contains null; leave a field out instead of writing null", path)
		}
	}
}

// loadInventory returns nil when no inventory was requested, which keeps the non-strict compile.
func loadInventory(inventoryPath, regionsPath string) (*inventory.Inventory, error) {
	if inventoryPath == "" {
		if regionsPath != "" {
			return nil, errors.New("--regions is only used together with --inventory")
		}
		return nil, nil
	}
	// Without the registry nothing would know which region codes exist, and a misspelled region
	// scope would compile unchecked.
	if regionsPath == "" {
		return nil, errors.New("--inventory requires --regions: without the region registry, region scopes would go unchecked")
	}
	return inventory.LoadFiles(inventoryPath, regionsPath)
}

// usageFor is the usage of the command under the name it was called as.
func usageFor(name string) string {
	return `usage: ` + name + ` validate [--inventory inventory.json --regions regions.json] <policy.json>
       ` + name + ` evaluate [--inventory inventory.json --regions regions.json] <policy.json> <context.json> <destination.json>
eval is the short spelling of evaluate. Flags come before the files. --inventory requires --regions: region codes come from the region registry.`
}

// Run is the command. name is what it was called as, for the usage; args are the arguments
// without it.
//
// The verb is read before any flag is, so an unknown one is refused with a help flag as without
// it. Help is `help` before the verb, and `-h` or `--help` before the verb or among the flags
// after it: it is the usage on stdout and exit 0. After the first file a `--help` is a file
// name, and a file may be called help.
func Run(name string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usageFor(name))
		return 2
	}
	cmd := args[0]
	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, usageFor(name))
		return 0
	case "validate", "eval", "evaluate":
	default:
		return fail(stderr, "unknown command %q", cmd)
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	// The usage is printed where the outcome wants it: on stdout for help, on stderr for an
	// error. The flag package prints it itself for both.
	fs.Usage = func() {}
	inventoryPath := fs.String("inventory", "", "fleet inventory file: every device with its region, groups and roles")
	regionsPath := fs.String("regions", "", "region registry file; required together with -inventory")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stdout, usageFor(name))
			return 0
		}
		fmt.Fprintln(stderr, usageFor(name))
		return 2
	}
	// A flag that was passed with an empty value is not a flag that was left out. An automation
	// with an empty variable must get an error, not the permissive mode and its exit status 0
	// for a policy nobody checked.
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for _, f := range []struct{ name, path string }{{"inventory", *inventoryPath}, {"regions", *regionsPath}} {
		if given[f.name] && strings.TrimSpace(f.path) == "" {
			return fail(stderr, "--%s needs a path", f.name)
		}
	}
	inv, err := loadInventory(*inventoryPath, *regionsPath)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	files := fs.Args()
	want := 3 // evaluate: a policy, a context and a destination
	if cmd == "validate" {
		want = 1
	}
	if len(files) != want {
		if want == 3 && len(files) < want {
			return fail(stderr, "%s requires context.json and destination.json", cmd)
		}
		fmt.Fprintln(stderr, usageFor(name))
		return 2
	}
	var p policy.Policy
	if err := readJSON(files[0], &p); err != nil {
		return fail(stderr, "%v", err)
	}
	compiled, err := policy.Compile(p)
	if inv != nil {
		compiled, err = policy.CompileWithInventory(p, inv.PolicyInventory())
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
	case "eval", "evaluate":
		c, err := readContext(files[1])
		if err != nil {
			return fail(stderr, "%v", err)
		}
		var d policy.Destination
		// An unknown device, region or group would fall back to the broader scopes and still get a
		// decision. The context must also agree with the membership of its device; the inventory
		// then completes it, so that no scope of the device is left out of the evaluation.
		if inv != nil {
			resolved, err := inv.PolicyInventory().ResolveContext(c)
			if err != nil {
				return fail(stderr, "invalid context: %v", err)
			}
			c = resolved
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
