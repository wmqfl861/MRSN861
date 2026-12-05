// Command mrsn-substrate-doctor checks, without changing anything on it, that a NetBird
// instance is in the state MRSN relies on. It is kept as the name the runbooks use;
// `mrsn substrate doctor` is the same command.
package main

import (
	"os"

	"github.com/wmqfl861/MRSN861/internal/substratedoctor"
)

func main() {
	os.Exit(substratedoctor.Run(os.Args[1:], substratedoctor.Command{Getenv: os.Getenv, Stdout: os.Stdout, Stderr: os.Stderr}))
}
