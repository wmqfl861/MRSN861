package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/wmqfl861/MRSN861/internal/enrollment"
	"github.com/wmqfl861/MRSN861/internal/inventory"
	"github.com/wmqfl861/MRSN861/internal/reconcile"
)

const reconcileCommand = "mrsn inventory reconcile"

const reconcileUsage = "usage: mrsn inventory reconcile --inventory inventory.json --regions regions.json --enrollment-db enrollment.db"

// reconcileInventory checks that the inventory and the enrollment records agree. It reads the
// inventory, the region registry and the enrollment database, prints the report as JSON, and
// changes nothing: the database is opened to read, and is neither created nor upgraded.
//
// Exit codes: 0 the two agree, 1 they disagree, 2 a usage error or an input that could not be
// read. A store that cannot be read completely is never a report: it is an error.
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
			return reconcileUsageError(cmd.stderr, "--%s is required", f.name)
		}
	}
	if flags.NArg() != 0 {
		return reconcileUsageError(cmd.stderr, "takes no arguments")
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

// readAndCheck reads the enrollment database as it is and compares it with the inventory. The
// database has to exist and to be at the schema version the store reads: this command does not
// create it and does not upgrade it, because that is the enrollment service's to do.
//
// Every record is one the enrollment lifecycle could have written before it is used as
// evidence. A store that cannot be read completely, or a record that cannot be, is an error
// and never a report.
func readAndCheck(inv *inventory.Inventory, dbPath string) (reconcile.Report, error) {
	db, err := enrollment.OpenSQLiteReadOnly(dbPath)
	if err != nil {
		return reconcile.Report{}, err
	}
	defer db.Close()
	version, err := enrollment.SchemaVersion(db)
	if err != nil {
		return reconcile.Report{}, fmt.Errorf("the enrollment database %s: %w", dbPath, err)
	}
	if version != enrollment.CurrentSchemaVersion {
		return reconcile.Report{}, fmt.Errorf("the enrollment database %s is at schema version %d, and this command reads version %d: upgrade it with the enrollment service", dbPath, version, enrollment.CurrentSchemaVersion)
	}
	store, err := enrollment.NewSQLiteStore(db)
	if err != nil {
		return reconcile.Report{}, err
	}
	records, err := store.List()
	if err != nil {
		return reconcile.Report{}, fmt.Errorf("the enrollment database %s: %w", dbPath, err)
	}
	report, err := reconcile.Check(inv, records)
	if err != nil {
		return reconcile.Report{}, fmt.Errorf("the enrollment database %s: %w", dbPath, err)
	}
	return report, nil
}

// reconcileUsageError states the reason, then the usage of this command, and is the exit status
// of a usage error.
func reconcileUsageError(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, reconcileCommand+": "+format+"\n", args...)
	fmt.Fprintln(stderr, reconcileUsage)
	return exitUsage
}

// inputError states why an input could not be used. It prints no usage: the command was
// called as intended, and the input is what is wrong.
func inputError(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, format+"\n", args...)
	return exitUsage
}
