package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/wmqfl861/MRSN861/internal/inventory"
	"github.com/wmqfl861/MRSN861/internal/reconcile"
)

const reconcileCommand = "mrsn inventory reconcile"

const reconcileUsage = "usage: mrsn inventory reconcile --inventory inventory.json --regions regions.json --enrollment-db enrollment.db"

// reconcileInventory checks that the inventory and the enrollment records agree. It reads the
// inventory, the region registry and the enrollment database, prints the report as JSON, and
// changes nothing: the database is opened to read, and is neither created nor upgraded.
//
// Exit codes: 0 the two agree, 1 they disagree, 2 a usage error or an input the command cannot
// use. A store that cannot be read completely, and a record the enrollment lifecycle could not
// have written, are errors and never a report.
func reconcileInventory(args []string, cmd command) int {
	flags := flag.NewFlagSet(reconcileCommand, flag.ContinueOnError)
	flags.SetOutput(cmd.stderr)
	flags.Usage = func() {}
	inventoryPath := flags.String("inventory", "", "fleet inventory file: every device with its region, groups and roles")
	regionsPath := flags.String("regions", "", "region registry file")
	dbPath := flags.String("enrollment-db", "", "enrollment database of the enrollment service; it is read and not changed")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(cmd.stdout, reconcileUsage)
			return 0
		}
		fmt.Fprintln(cmd.stderr, reconcileUsage)
		return exitUsage
	}
	// Every input is required, and an empty value is not a value.
	for _, f := range []struct{ name, path string }{{"inventory", *inventoryPath}, {"regions", *regionsPath}, {"enrollment-db", *dbPath}} {
		if strings.TrimSpace(f.path) == "" {
			return commandUsageError(cmd.stderr, reconcileCommand, reconcileUsage, "--%s is required", f.name)
		}
	}
	if flags.NArg() != 0 {
		return commandUsageError(cmd.stderr, reconcileCommand, reconcileUsage, "takes no arguments")
	}
	inv, err := inventory.LoadFiles(*inventoryPath, *regionsPath)
	if err != nil {
		return inputError(cmd.stderr, "%v", err)
	}
	report, err := readAndCheck(inv, *dbPath)
	if err != nil {
		return inputError(cmd.stderr, "%v", err)
	}
	encoder := json.NewEncoder(cmd.stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return inputError(cmd.stderr, "%s: could not write the report", reconcileCommand)
	}
	if !report.Agree() {
		return exitNotPassed
	}
	return 0
}

// readAndCheck reads the enrollment database as it is and compares it with the inventory.
//
// Everything is read in one state of the store, and every record is one the enrollment
// lifecycle could have written before it is used as evidence. A record that cannot be is an
// error and never a report. How the store is read, and what is refused, is
// readEnrollmentRecords.
func readAndCheck(inv *inventory.Inventory, dbPath string) (reconcile.Report, error) {
	records, err := readEnrollmentRecords(dbPath)
	if err != nil {
		return reconcile.Report{}, err
	}
	report, err := reconcile.Check(inv, records)
	if err != nil {
		return reconcile.Report{}, fmt.Errorf("the enrollment database %s: %w", dbPath, err)
	}
	return report, nil
}

// commandUsageError states the reason, then the usage of the command it names, and is the exit
// status of a usage error.
func commandUsageError(stderr io.Writer, command, usage, format string, args ...any) int {
	fmt.Fprintf(stderr, command+": "+format+"\n", args...)
	fmt.Fprintln(stderr, usage)
	return exitUsage
}

// inputError states why an input could not be used. It prints no usage: the command was
// called as intended, and the input is what is wrong.
func inputError(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, format+"\n", args...)
	return exitUsage
}
