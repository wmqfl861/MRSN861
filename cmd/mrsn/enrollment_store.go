package main

import (
	"fmt"

	"github.com/wmqfl861/MRSN861/internal/enrollment"
)

// readEnrollmentRecords opens the enrollment database to read and reads every request of one
// state of it, the oldest first. The commands of mrsn read a store this way and no other.
//
// The database has to exist, and it has to be one Init leaves alone. A command does not create
// it and does not upgrade it. A database that is not as the service leaves it is refused: its
// records may not mean what the current ones do, and a request table that is not the real one
// would answer with an empty store. Nothing is changed: the database is opened to read, and a
// read-only open leaves the database file as it is. A store that cannot be read is an error that
// names the database, and never a shorter list.
func readEnrollmentRecords(dbPath string) ([]enrollment.Request, error) {
	db, err := enrollment.OpenSQLiteReadOnly(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	records, err := enrollment.ReadCurrent(db)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dbPath, err)
	}
	return records, nil
}
