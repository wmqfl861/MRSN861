package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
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

const usage = `Usage:
  mrsn-substrate-doctor -url <https base URL of the NetBird management API>

Checks that the NetBird instance is in the state MRSN relies on, and prints the report as
JSON: the management server runs the pinned version, no policy is named Default, no policy
rule references the All group (including SSH authorization), and no setup key exists.
Nothing on the instance is changed.

The API token is read from the ` + TokenEnv + ` environment variable. It must belong to an
admin or owner, because only those users may list policies.

Exit codes: 0 every check passed, 1 a check failed or could not be verified, 2 usage error.
`

// command holds what run needs from its surroundings.
type command struct {
	getenv func(string) string
	// client is nil on the command line, where a client with the adapter's default timeout
	// and the system roots is used. Tests supply one that trusts their server.
	client *http.Client
	stdout io.Writer
	stderr io.Writer
}

func main() {
	os.Exit(run(os.Args[1:], command{getenv: os.Getenv, stdout: os.Stdout, stderr: os.Stderr}))
}

func run(args []string, cmd command) int {
	flags := flag.NewFlagSet("mrsn-substrate-doctor", flag.ContinueOnError)
	// The flag parser echoes invalid arguments; do not surface potentially secret text.
	flags.SetOutput(io.Discard)
	flags.Usage = func() {}
	baseURL := flags.String("url", "", "https base URL of the NetBird management API")
	if err := flags.Parse(args); err != nil {
		if err != flag.ErrHelp {
			fmt.Fprintln(cmd.stderr, "mrsn-substrate-doctor: invalid arguments")
		}
		fmt.Fprint(cmd.stderr, usage)
		return exitUsage
	}
	if flags.NArg() != 0 || strings.TrimSpace(*baseURL) == "" {
		fmt.Fprint(cmd.stderr, usage)
		return exitUsage
	}
	token := strings.TrimSpace(cmd.getenv(TokenEnv))
	if token == "" {
		fmt.Fprintf(cmd.stderr, "mrsn-substrate-doctor: %s is not set\n", TokenEnv)
		return exitUsage
	}
	client, err := netbird.NewClient(netbird.Config{BaseURL: *baseURL, APIToken: token, HTTPClient: cmd.client})
	if err != nil {
		fmt.Fprintf(cmd.stderr, "mrsn-substrate-doctor: %v\n", err)
		return exitUsage
	}
	report := client.CheckHealth(context.Background())
	encoder := json.NewEncoder(cmd.stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		fmt.Fprintln(cmd.stderr, "mrsn-substrate-doctor: could not write report")
		return exitNotPassed
	}
	if !report.OK {
		return exitNotPassed
	}
	return exitPass
}
