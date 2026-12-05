// Command mrsn-policy-check validates a JSON routing policy and evaluates it for a context and
// a destination. It does not modify routes or firewalls, call NetBird or proxy traffic. It is
// kept as the name the CI and the runbooks use; `mrsn policy` is the same command.
package main

import (
	"os"

	"github.com/wmqfl861/MRSN861/internal/policycheck"
)

func main() {
	os.Exit(policycheck.Run("mrsn-policy-check", os.Args[1:], os.Stdout, os.Stderr))
}
