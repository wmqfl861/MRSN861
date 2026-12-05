// Package substratedoctor is the command behind `mrsn-substrate-doctor` and `mrsn substrate
// doctor`: a read-only check that a NetBird instance is in the state MRSN relies on.
package substratedoctor

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/wmqfl861/MRSN861/internal/netbird"
)

// TokenEnv holds the NetBird API token. The token is never taken from a flag: flags are
// visible in process lists and shell history.
const TokenEnv = "NETBIRD_API_TOKEN"

const (
	exitPass      = 0
	exitNotPassed = 1
	exitUsage     = 2
)

// usageFor is the usage of the command under the name it was called as.
func usageFor(name string) string {
	return `Usage:
  ` + name + ` -url <https base URL of the NetBird management API>

Checks that the NetBird instance is in the state MRSN relies on, and prints the report as
JSON: the management server runs the pinned version, no policy is named Default, no policy
rule references the All group (including SSH authorization), and no setup key exists.
Nothing on the instance is changed.

The API token is read from the ` + TokenEnv + ` environment variable. It must belong to an
admin or owner, because only those users may list policies.

Exit codes: 0 every check passed, 1 a check failed or could not be verified, 2 usage error.
`
}

// Command holds what Run needs from its surroundings.
type Command struct {
	// Name is what the command was called as, for the usage and the messages. It is
	// mrsn-substrate-doctor when left out.
	Name   string
	Getenv func(string) string
	// Client is nil on the command line, where a client with the adapter's default timeout
	// and the system roots is used. Tests supply one that trusts their server.
	Client *http.Client
	Stdout io.Writer
	Stderr io.Writer
}

// Run is the command: args are the arguments without the program name.
//
// Asking for help is not a usage error: the usage is on stdout, the exit status is 0, and the
// token is not looked for.
func Run(args []string, cmd Command) int {
	name := cmd.Name
	if name == "" {
		name = "mrsn-substrate-doctor"
	}
	if len(args) > 0 && slices.Contains([]string{"help", "-h", "--help"}, args[0]) {
		fmt.Fprint(cmd.Stdout, usageFor(name))
		return exitPass
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	// The flag parser echoes invalid arguments; do not surface potentially secret text.
	flags.SetOutput(io.Discard)
	flags.Usage = func() {}
	baseURL := flags.String("url", "", "https base URL of the NetBird management API")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			fmt.Fprint(cmd.Stdout, usageFor(name))
			return exitPass
		}
		fmt.Fprintf(cmd.Stderr, "%s: invalid arguments\n", name)
		fmt.Fprint(cmd.Stderr, usageFor(name))
		return exitUsage
	}
	if flags.NArg() != 0 || strings.TrimSpace(*baseURL) == "" {
		fmt.Fprint(cmd.Stderr, usageFor(name))
		return exitUsage
	}
	token := strings.TrimSpace(cmd.Getenv(TokenEnv))
	if token == "" {
		fmt.Fprintf(cmd.Stderr, "%s: %s is not set\n", name, TokenEnv)
		return exitUsage
	}
	client, err := netbird.NewClient(netbird.Config{BaseURL: *baseURL, APIToken: token, HTTPClient: cmd.Client})
	if err != nil {
		fmt.Fprintf(cmd.Stderr, "%s: %v\n", name, err)
		return exitUsage
	}
	report := client.CheckHealth(context.Background())
	encoder := json.NewEncoder(cmd.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		fmt.Fprintf(cmd.Stderr, "%s: could not write report\n", name)
		return exitNotPassed
	}
	if !report.OK {
		return exitNotPassed
	}
	return exitPass
}
