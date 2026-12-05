# MRSN Reconciliation — Inventory Against the Enrollment Records

## Purpose
The inventory is the desired state: which devices exist and which roles each holds. The enrollment records are the evidence: for each device, the request the owner approved, with the fingerprint they approved and the roles they approved.

Neither is complete without the other. An inventory that gives a device a role nobody approved is a role without approval. A device with an active, approved request that the inventory does not list holds access the desired state does not describe, and no policy is evaluated for it: its context is refused as that of an unknown device.

Package `internal/reconcile` compares the two and reports every disagreement. It reads no store and changes nothing: the caller hands it the records, and the command prints the report. `reconcile.Check` takes a slice of records and cannot see where they came from. They have to be every request of one state of a store at the current schema, which `enrollment.ReadCurrent` reads. The command hands it nothing else. That each record is evidence the lifecycle could have written, `Check` sees to itself.

## Rules
A device is authorized by its `ACTIVE` request only. A request that is pending, provisioning or ended authorizes nothing. A record in the migration quarantine (`LEGACY_RECONCILIATION`) is audit data and authorizes nothing either.

| Finding | When | What the message says |
| --- | --- | --- |
| `NOT_ENROLLED` | The inventory gives the device roles, and the store has no request for it. | The roles the inventory gives. |
| `NOT_ACTIVE` | The inventory gives the device roles, and no request for it is `ACTIVE`. | The roles, and the status of its latest request. |
| `ROLE_NOT_APPROVED` | The device is `ACTIVE`, and its request did not approve a role the inventory gives it. | That role. |
| `ROLE_NOT_GIVEN` | The device is `ACTIVE` with a role the inventory does not give it. | That role. |
| `SEVERAL_ACTIVE` | More than one request for the device is `ACTIVE`. | How many. The roles are not compared against either: which request is the device cannot be told. |
| `NOT_IN_INVENTORY` | A device has an `ACTIVE` request, and the inventory does not list it. | How many requests are `ACTIVE`. Reported once per device. |

- The roles have to agree in both directions. A gateway the inventory gives the `EGRESS` role to needs a request that approved `EGRESS`; a request that approved `EGRESS` for a device the inventory lists as a `PEER` is a finding too.
- An earlier request that ended does not matter when a later one is `ACTIVE`: the `ACTIVE` request is the evidence.
- A device whose requests all ended, and that the inventory does not list, has no local `ACTIVE` authorization, and is not reported. That is all it has: the check does not prove that the cleanup of its substrate resources ran.
- A finding names the device and says what the two records state: the role or the count in question. It carries nothing else of an enrollment record, not the ID of a request, not a label, a fingerprint, a key, a setup key or a peer.
- The findings are in one order, by kind, then device, then message, whatever order the records list their roles in or come in themselves.
- A record has to be one the enrollment lifecycle could have written (`enrollment.ValidRecord`). One that is not makes the check fail: its status and its roles are not evidence, and a report of agreement made from it would be a false assurance. The command then exits with 2 and names the record, on stderr, by its ID and its device. `mrsn enrollment list --enrollment-db enrollment.db`, on the same database, shows it with what is wrong with it. Find it by its request ID. `--device <device ID>` narrows the listing to its device when the device is one that can be passed, and a device can have several requests, so the request ID is what tells the record: confirm the entry by it. When the device ID of the record is not one that can be passed, leave `--device` out. This holds for a record of a device the inventory does not list as much as for any other. What the service writes is never refused for it: not a record whose stored times run backwards, which a clock that stepped back can leave; not one with an actor of a transition it never reached, which a row the migration kept can carry; and not one with a time that is not set, because the service refuses to write one.
- A store that cannot be read completely is an error and not a shorter report. A check that passed on the part it could read would be a false assurance.

## Command
```
mrsn inventory reconcile --inventory inventory.json --regions regions.json --enrollment-db enrollment.db
```
The report is JSON on stdout: the number of devices the inventory lists, the number of requests that are `ACTIVE`, and the findings, an empty list when the two agree.

```
{
  "devices": 4,
  "active": 3,
  "findings": [
    {
      "kind": "NOT_ENROLLED",
      "device": "cn-server-01",
      "message": "the inventory gives it PEER, and the enrollment store has no request for it"
    }
  ]
}
```

Exit codes: 0 the two agree, 1 they disagree, 2 a usage error, an input that could not be read, or a record that is not evidence. A disagreement is a result, not an error: the command ran, and the report says what disagrees.

The exit code is that of the built command. `go run ./cmd/mrsn ...` exits with 1 whenever the command exits with anything but 0, so a script that needs to tell a disagreement from an input that could not be read builds the command first (`go build -o mrsn ./cmd/mrsn`).

## What the command reads
The inventory and the region registry are read with `inventory.LoadFiles`, as `mrsn policy` reads them. Every flag is required, and an empty value is not a value.

The enrollment database is opened to read, with `enrollment.OpenSQLiteReadOnly`:

- A path without a database is an error, and the file is not created. A directory is refused.
- Every write to the database through the connection fails. `mode=ro` protects the database file; it is no promise about the directory, which the side files described next may change.
- The database file is left as it is: its bytes, its modification time and its journal mode. Its directory is not guaranteed to be left as it is. A database in the write-ahead log mode is opened as one, and SQLite uses the two side files that any reader of such a database needs, `enrollment.db-wal` and `enrollment.db-shm`, next to it. Beside a database the service left closed, the command creates them and leaves them there, and writes nothing ahead.
- Where nothing may be written next to the database, read a copy of it, and take the copy with SQLite's own backup: the `.backup` command of the `sqlite3` shell, or `VACUUM INTO`, which is the one the tests run. Copying the database file alone is not safe while the service runs. The log holds what the service committed since its last checkpoint, the file alone holds the state before that, and a copy of it passes every check of the schema and reports a state the store no longer has, with nothing to show for it. The file alone is the store when the last connection has closed the database cleanly, which carries the log into the file and removes it. A service that crashed, or was killed, did not close it. While connections are open, the file holds what the checkpoints so far have carried over, which may be some, all or none of the log: the file alone cannot be told from the store.
- That the path is a regular file is checked before the database is opened. The check follows a symbolic link.

The requests are read with `enrollment.ReadCurrent`, and the command reads them through nothing else:

- The database has to be one `Init` leaves alone: the version marker is there and says 3, the request table and the audit table are the ones the store writes, and the expiry index is in place. A database at another version is refused. The command does not upgrade it: that is the enrollment service's to do (`Init`). A marker of the current version over a request table that is not the real one is refused as well: nothing would be wrong with the version, and the table would answer with an empty store.
- Everything is one state of the store. The checks of the schema and the one statement that reads every row share one read transaction. A request that the service changes, adds or removes meanwhile is seen before or after the change, never one row from before the change with another from after it.
- The rows are ordered by `created_at`, then by ID, and each is decoded and checked exactly as `Get` checks it. A row that `Get` refuses is an error and never a request left out.
- A store that `Init` upgraded from an earlier version is read like one born at the current one.

The command hands `reconcile.Check` what `ReadCurrent` read, and nothing else. The guarantee of these reads is the command's. `Check` itself takes a slice of records and cannot see where they came from, and a caller that brings it records from anywhere else takes that precondition on itself: a part of a store, rows of one moment with rows of another, or the rows of an older store, whose `ACTIVE` does not mean what the current one does. In this store there is no way to list a store around the reader: `List` on a store is the same read, the gate on the schema included.

No credential is read. The token of `mrsn substrate doctor` is the only one any command uses.

## Limits
- An `ACTIVE` request is the evidence that the owner approved the device and its roles. It is not proof that the substrate agrees: the check does not read NetBird, and does not compare the peer or the groups the device holds there.
- The check compares device IDs and roles. It does not compare the device key the request bound with the key the substrate holds, the region the device reported at enrollment with the region the inventory assigns, or the label.
- Nothing resolves a finding. The inventory is edited and reviewed; a device that should no longer hold access is revoked through the enrollment service. The check tells the owner which record to change, and says nothing about which one is wrong.
- Nothing writes the inventory when a request becomes `ACTIVE`. The device record is still added by hand.
