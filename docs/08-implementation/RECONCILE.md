# MRSN Reconciliation — Inventory Against the Enrollment Records

## Purpose
The inventory is the desired state: which devices exist and which roles each holds. The enrollment records are the evidence: for each device, the request the owner approved, with the fingerprint they approved and the roles they approved.

Neither is complete without the other. An inventory that gives a device a role nobody approved is a role without approval. A device with an active, approved request that the inventory does not list holds access the desired state does not describe, and no policy is evaluated for it: its context is refused as that of an unknown device.

Package `internal/reconcile` reads both and reports every disagreement. It changes nothing: not the inventory, not the store, not the substrate.

## Rules
A device is authorized by its `ACTIVE` request only. A request that is pending, provisioning or ended authorizes nothing. A record in the migration quarantine (`LEGACY_RECONCILIATION`) is audit data and authorizes nothing either.

| Finding | When | What the message says |
| --- | --- | --- |
| `NOT_ENROLLED` | The inventory gives the device roles, and the store has no request for it. | The roles the inventory gives. |
| `NOT_ACTIVE` | The inventory gives the device roles, and no request for it is `ACTIVE`. | The roles, and the status of its latest request. |
| `ROLE_NOT_APPROVED` | The device is `ACTIVE`, and its request did not approve a role the inventory gives it. | The role, the request, and the roles that request approved. |
| `ROLE_NOT_GIVEN` | The device is `ACTIVE` with a role the inventory does not give it. | The role and the request. |
| `SEVERAL_ACTIVE` | More than one request for the device is `ACTIVE`. | How many. The roles are not compared against either: which request is the device cannot be told. |
| `NOT_IN_INVENTORY` | A device has an `ACTIVE` request, and the inventory does not list it. | How many requests are `ACTIVE`. Reported once per device. |

- The roles have to agree in both directions. A gateway the inventory gives the `EGRESS` role to needs a request that approved `EGRESS`; a request that approved `EGRESS` for a device the inventory lists as a `PEER` is a finding too.
- An earlier request that ended does not matter when a later one is `ACTIVE`: the `ACTIVE` request is the evidence.
- A device whose requests all ended and that the inventory does not list holds nothing, and is not reported.
- The findings carry no part of an enrollment record: no token hash, no key. They are in one order, by kind, then device, then message, whatever order the store lists its records and their roles in.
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

Exit codes: 0 the two agree, 1 they disagree, 2 a usage error or an input that could not be read. A disagreement is a result, not an error: the command ran.

## What the command reads
The inventory and the region registry are read with `inventory.LoadFiles`, as `mrsn policy` reads them. Every flag is required, and an empty value is not a value.

The enrollment database is opened to read, with `enrollment.OpenSQLiteReadOnly`:

- A path without a database is an error, and the file is not created.
- A database at another schema version than `enrollment.CurrentSchemaVersion` is refused by its version. The command does not upgrade it: that is the enrollment service's to do (`Init`).
- Every write through the connection fails. The command changes nothing in the file, not even its journal mode.
- The schema version is read with `enrollment.SchemaVersion`, which reads the marker as `Init` does and refuses a marker table that is not the one the store writes.

The requests are read with `List`, which returns every request through `Get`, so a row that `Get` refuses is an error and never a request left out.

No credential is read. The token of `mrsn substrate doctor` is the only one any command uses.

## Limits
- The check is not one snapshot of the store. `List` reads one request at a time, so a store that changes while it is read gives a report of a moment in between. Run it again to confirm a finding that a concurrent enrollment could explain.
- An `ACTIVE` request is the evidence that the owner approved the device and its roles. It is not proof that the substrate agrees: the check does not read NetBird, and does not compare the peer or the groups the device holds there.
- The check compares device IDs and roles. It does not compare the device key the request bound with the key the substrate holds, the region the device reported at enrollment with the region the inventory assigns, or the label.
- Nothing resolves a finding. The inventory is edited and reviewed; a device that should no longer hold access is revoked through the enrollment service. The check tells the owner which record to change, and says nothing about which one is wrong.
- Nothing writes the inventory when a request becomes `ACTIVE`. The device record is still added by hand.
