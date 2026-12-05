// Command mrsn is the MRSN command line. It changes nothing on a host and, apart from the read-only
// check of a NetBird instance, contacts no service. mrsn-policy-check and
// mrsn-substrate-doctor are the same commands under the names the CI and the runbooks use.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/wmqfl861/MRSN861/internal/policycheck"
	"github.com/wmqfl861/MRSN861/internal/substratedoctor"
)

const usage = `usage: mrsn <command> [arguments]

  mrsn policy validate [--inventory inventory.json --regions regions.json] <policy.json>
  mrsn policy evaluate [--inventory inventory.json --regions regions.json] <policy.json> <context.json> <destination.json>
  mrsn inventory reconcile --inventory inventory.json --regions regions.json --enrollment-db enrollment.db
  mrsn substrate doctor -url <https base URL of the NetBird management API>

mrsn policy validates a JSON routing policy and, for a device and a destination, evaluates it.
  It does not modify routes or firewalls, call NetBird or proxy traffic. eval is the short
  spelling of evaluate.
mrsn inventory reconcile checks that the inventory and the enrollment records agree, and
  prints the report as JSON. It reads the enrollment database and changes nothing in it.
mrsn substrate doctor checks, without changing anything on it, that a NetBird instance is in
  the state MRSN relies on. The API token is read from the NETBIRD_API_TOKEN environment
  variable and must belong to an admin or an owner.

Exit codes: mrsn policy exits with 2 on a usage error or an invalid input. mrsn inventory
reconcile exits with 0 when the two agree, 1 when they do not, and 2 on a usage error or an
input it cannot use: one it cannot read, or an enrollment record the service could not have
written. mrsn substrate doctor exits with 0 when every check passed, 1 when a check failed or
could not be verified, and 2 on a usage error.
`

const (
	policyCommand = "mrsn policy"
	doctorCommand = "mrsn substrate doctor"
	// exitPassed is 0.
	exitNotPassed = 1
	exitUsage     = 2
)

// command holds what run needs from its surroundings.
type command struct {
	getenv func(string) string
	stdout io.Writer
	stderr io.Writer
}

func main() {
	os.Exit(run(os.Args[1:], command{getenv: os.Getenv, stdout: os.Stdout, stderr: os.Stderr}))
}

// run dispatches; args are the arguments without the program name.
func run(args []string, cmd command) int {
	if len(args) == 0 {
		return usageError(cmd.stderr, "mrsn: a command is required")
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(cmd.stdout, usage)
		return 0
	case "policy":
		return policycheck.Run(policyCommand, args[1:], cmd.stdout, cmd.stderr)
	case "inventory":
		if len(args) < 2 {
			return usageError(cmd.stderr, "mrsn: inventory requires reconcile")
		}
		if args[1] != "reconcile" {
			return usageError(cmd.stderr, "mrsn: unknown inventory subcommand %q", args[1])
		}
		return reconcileInventory(args[2:], cmd)
	case "substrate":
		if len(args) < 2 {
			return usageError(cmd.stderr, "mrsn: substrate requires doctor")
		}
		if args[1] != "doctor" {
			return usageError(cmd.stderr, "mrsn: unknown substrate subcommand %q", args[1])
		}
		return substratedoctor.Run(args[2:], substratedoctor.Command{Name: doctorCommand, Getenv: cmd.getenv, Stdout: cmd.stdout, Stderr: cmd.stderr})
	default:
		return usageError(cmd.stderr, "mrsn: unknown command %q", args[0])
	}
}

// usageError states the reason, then the usage, and is the exit status of a usage error.
func usageError(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, format+"\n", args...)
	fmt.Fprint(stderr, usage)
	return exitUsage
}
