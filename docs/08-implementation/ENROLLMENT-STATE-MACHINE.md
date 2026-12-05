# Enrollment State Machine

NetBird setup-key registration is not MRSN owner approval. MRSN issues a short-lived one-time token and displays the fingerprint of the device public key. The owner compares the fingerprint with the value displayed locally on the joining device before approval. Nothing on the substrate is created before the owner has approved and the device has proved that it holds the private key.

Lifecycle: `PENDING -> APPROVED -> PROVISIONING -> ACTIVE`, plus the terminal states `REJECTED`, `EXPIRED` and `REVOKED`. `CONSUMED` no longer exists: a consumed token means provisioning has started, not that a peer exists.

`LEGACY_RECONCILIATION` is a migration quarantine, not a normal transition or authorization. Historical IDs are retained for owner-assisted reconciliation, which must independently verify the live peer before any remote action. The service does not provision, activate, revoke or automatically clean up these records, and migration performs no remote mutations.

## Transitions

| From | Call | To | Recorded on the request |
| --- | --- | --- | --- |
| `PENDING` | `Approve` / `ApproveWithRoles(id, fingerprint, actor)` | `APPROVED` | `approved_at`, `approved_by`, `approved_roles` |
| `PENDING` | `Reject(id, actor)` | `REJECTED` | `rejected_at`, `rejected_by` |
| `PENDING`, `APPROVED` | `Expire(id)`, or any `Approve*` / `Consume` after the deadline | `EXPIRED` | `expires_at` is the time of expiry |
| `APPROVED` | `Consume(id, token, signature)` | `PROVISIONING` | `consumed_at` |
| `PROVISIONING` | `SetSetupKey(id, keyID)` | unchanged | `substrate_setup_key_id` |
| `PROVISIONING` with a bound setup-key ID | `MarkActive(id, peerID)` | `ACTIVE` | `substrate_peer_id`, `activated_at` |
| `APPROVED`, `PROVISIONING`, `ACTIVE` | `Revoke(id, actor)` | `REVOKED` | `revoked_at`, `revoked_by` |
| `REJECTED`, `EXPIRED`, `REVOKED` | `Cleanup(id)` | unchanged | `substrate_cleaned_at` |

- The actor is the identity an approval, rejection or revocation is recorded under. It is required and must not be blank. Operations that record or check times take the current time from the caller.
- Repeating an applied transition while it still matches stored state is idempotent: the first approval, rejection or revocation stays on record, including when two callers apply the same transition concurrently. A repeated terminal transition can retry cleanup. `MarkActive` requires the same peer ID on repeat; `SetSetupKey` is idempotent for the same key ID and returns the state it reads after the bind.
- A confirmed state conflict returns `ErrConflict`; on a request that is already `EXPIRED`, `Approve*` and `Consume` return `ErrExpired`. `Consume` is not idempotent: a second call, even with the same token and signature, cannot redeem the token again.
- `TokenHash` and `ExpiresAt` are written once, at `Issue`. Transitions change the status, the audit fields and the substrate references only.

## Proof of device key possession (CR-05)

`Issue` binds the request to the device identity (`Input.DeviceID`, required) and stores the 32-byte Ed25519 public key in `device_public_key`. Only a canonical RFC 8032 encoding of a nonidentity point in the prime-order subgroup is accepted. The SHA-256 fingerprint of those bytes is what the owner approves.

For an unexpired `APPROVED` request, `Consume` checks:

1. the raw token, compared in constant time against the stored hash;
2. that the stored key passes the same point checks and its SHA-256 fingerprint matches the approved record;
3. an Ed25519 signature by that key over `ConsumeMessage(requestID, token)`, which is `"mrsn-enroll-v1\x00" + requestID + "\x00" + hex(sha256(token))`. The exported helper is the single definition of these bytes.

An invalid stored key returns `ErrInvalidInput`, a fingerprint mismatch returns `ErrFingerprintMismatch`, and a missing, malformed or wrong signature returns `ErrInvalidSignature`. None redeems the token or changes the approved record.

Residual limitation: the signed message is the same for every attempt on a request. An attacker who captures both the token and a valid signature can replay them until the legitimate device has consumed the request; afterwards the single-use compare-and-swap still rejects every further attempt. Confidential transport between the device and the controller (TLS) is therefore still required. A fresh server nonce per attempt would close the window; it is not implemented because it changes the protocol (an extra round trip and new retry semantics) and only helps when the provisioning response is bound to the device key as well.

The boundary from the review still applies: NetBird peer objects do not expose the WireGuard public key. The MRSN device key and the NetBird peer are bound only by the process, because the one-time setup key is handed out after the signature check and nothing else.

## Device identity and peer binding (CR-10)

- `DeviceID` is asserted by the device at `Issue` and must match `^[A-Za-z0-9_-]{1,128}$`. The owner sees it at approval and can reject it. It is never changed afterwards and `Consume` does not accept one. The package does not check that two requests do not claim the same device ID. The inventory ([INVENTORY](INVENTORY.md)) refuses a device ID that is listed twice, in the same pattern, and `mrsn inventory reconcile` reports a device that has two `ACTIVE` requests ([RECONCILE](RECONCILE.md)). The orchestrator that creates the device record still has to enforce the same when it writes it; it does not exist yet.
- A peer exists only after registration, so `Consume` does not take a peer ID. The orchestrator, never the device, supplies the peer ID observed on the substrate. `MarkActive` checks the ID against the same pattern and requires a valid setup-key ID already bound to the request. That binding is historical evidence; the key need not still exist on the substrate.
- `SetSetupKey` records the ID of the setup key created for a `PROVISIONING` request. The atomic store bind accepts the first key, permits the same ID again as a no-op, and never replaces a binding. A confirmed losing bind returns `ErrConflict`; only the caller's own, independently identified unbound key may be removed. A success returns the authoritative record with the matching key ID, but if the current status is not `PROVISIONING` it does not permit more provisioning.
- `ErrSetupKeyBindingUnknown` means a write or its verification could not be confirmed, including a successful write followed by a failed read. Preserve the candidate ID and reconcile with authoritative state or retry `SetSetupKey` with the same ID. Do not use it, delete it as a loser, or create a replacement on that error. Treat other errors (including a missing record) as no permission to proceed or to infer ownership.

## Expiry

`ExpiresAt` is the issue time plus the TTL (1 minute to 24 hours). A `PENDING` or `APPROVED` request whose deadline has passed becomes `EXPIRED` when anything touches it: `Approve`, `Consume` apply the transition themselves and then return `ErrExpired`, and a sweeper can call `Expire` for requests nobody touches. An explicit `Reject` is the owner's decision and still succeeds after the deadline.

`ExpiresAt` is the validity of the token, not a deadline for provisioning. `PROVISIONING` and `ACTIVE` requests do not expire; the orchestrator must revoke a request whose device never registers (see the provisioning timeout below).

## Substrate orchestration seam (CR-10)

The package has no NetBird imports and makes no substrate calls. It exposes these hooks for an orchestrator:

- `SetSetupKey(id, keyID)` records the setup-key ID. `MarkActive(id, peerID, now)` is the final local commit after the orchestrator verifies all authorized peer effects; it does not perform or verify those effects itself.
- `Cleaner` has one method, `Cleanup(Request) error`. Pass it with `NewService(store, WithCleaner(cleaner))`. `ErrCleanupFailed` reports that cleanup did not succeed.

Transitions into `REJECTED`, `EXPIRED` or `REVOKED` commit the MRSN state first and then handle cleanup. This withdraws local authorization, not necessarily live substrate access: the cleanup that follows can fail, and the caller is told so (`ErrCleanupFailed`). A request that ended therefore authorizes nothing, and is no proof that its resources are gone. A cleanup time found on a request that had not ended is dropped by the transition: a request that has not ended has never been cleaned up, and a time left on it would make the cleanup that follows return at once. After revoking `PROVISIONING`, the service reads the committed request before deciding what to clean, because a first key bind can commit after the initial read without changing the status. If that read fails, revocation may already be persisted; the call returns the read error and does not mark cleanup complete. Retrying `Revoke` or `Cleanup` reads the current row.

- A successful cleanup is recorded in `substrate_cleaned_at`. An unset timestamp means cleanup has not been confirmed. The cleaner receives a copy of the stored request with its substrate references and must be idempotent: it can run more than once and concurrently for the same request. It must bound its own calls (it receives no context).
- Without a cleaner, a terminal transition with a recorded setup key or peer returns `ErrCleanupFailed`. A row without references can finish the local transition without a cleaner; that is not evidence that no orphaned resources exist outside the store.
- `Cleanup(id, now)` explicitly retries cleanup in a terminal state with a cleaner configured; on any other state it returns `ErrConflict`.

Required ordering for a future orchestrator (not implemented by this package):

1. Use one provisioning driver for the request: the one that redeemed the token, or a coordinated recovery worker. An atomic binding prevents replacing the recorded key; it cannot prevent multiple external creations or serialize external actions.
2. Record the creation attempt durably before creating a dedicated isolation group and a one-off setup key restricted to it. Record the exact resource IDs as they become known. Call `SetSetupKey` before handing out the key, and proceed only from a matching `PROVISIONING` record. Handle an uncertain write or read by reconciliation, not by deleting a potentially bound key. Names can help find candidates but do not establish ownership.
3. Verify which peer joined using the request's setup key. Persist the trusted observed peer ID and the evidence needed for reconciliation before any external membership mutation or move out of isolation. Promptly remove the one-off key and verify its removal, then apply and verify only the memberships allowed by `approved_roles`. Call `MarkActive` last; a request with incomplete or unverified work must not be marked `ACTIVE`.
4. If provisioning times out, revoke it. For terminal requests, clean up only attributable resources. The cleaner can use the stored setup-key and peer IDs; a key not yet bound, a peer not yet recorded, or an isolation group may need independently verified attribution from the provisioning record. This includes a peer already moved out of isolation before revocation or a failed activation commit.

The database write and the external steps are not atomic. A revoke, crash, or ambiguous response can leave partially applied memberships, an unrecorded resource, or pending cleanup even if the database transition is correct. A durable orchestration journal, restart reconciliation, and compensation for confirmed effects are required to recover those windows; a scan of `PROVISIONING` records or their isolation groups alone cannot do so. This package provides no journal or external reconciliation and these steps have not been verified against a live NetBird instance.

## Privileged-role approval hardening

An enrollment request may request PEER plus additional roles, but default `Approve` grants only PEER. An authorized owner must call `ApproveWithRoles` to explicitly approve additional requested roles. The approval function rejects roles that were not requested and rejects approval without PEER. The resulting `ApprovedRoles` field is the only role set that the provisioner may map to substrate groups; `RequestedRoles` is never an authorization grant.

## Persistence (CR-16)

The Store interface requires `Create`, `CompareAndSwap` and `BindSetupKey` to be atomic across processes. `MemoryStore` is test/prototype only. `SQLiteStore` takes a `database/sql` connection.

- The pinned driver is `modernc.org/sqlite` (pure Go, no cgo), declared in `go.mod` and registered by this package, so every binary that imports the package links it. `OpenSQLite(path)` returns a configured `*sql.DB`. The application passes it to `NewSQLiteStore` and calls `Init` through an explicit migration or startup step. `NewSQLiteStore` still accepts any `*sql.DB`, for tests or for a connection with other settings.
- `OpenSQLite` sets two things and leaves the rest at the driver's defaults:
  - A busy timeout of 10 seconds. Without it, contended writers may fail with `SQLITE_BUSY` before anyone redeems the token. The conditional update allows at most one winner; a timeout improves contention handling but does not make storage errors impossible.
  - WAL journal mode, so readers do not block the writer and the writer does not block readers. It requires a database on a local filesystem: every process that uses it has to run on the same host.
  - `synchronous` stays at the driver's `FULL` default; the application does not weaken that setting.
  - The path is resolved to an absolute one and passed as a `file:` URI, so a `#`, a `%` or a space stays in the file name instead of ending up in the connection parameters. The database is contacted at once, so an unusable path fails in `OpenSQLite` instead of on the first statement.
- `Init` reserves a SQLite writer before inspecting the schema and runs the migration in one transaction. It verifies a single version-3 row in `mrsn_enrollment_schema_version` before committing, without changing `PRAGMA user_version`. It recognizes the original unversioned table, known development tables with `substrate_setup_key_id`, and versions 1 and 2. Unknown table definitions, invalid required data, or unexpected triggers on the version table stop the upgrade. Rebuilding the request table also refuses unexpected dependent indexes, triggers or foreign keys.
- `substrate_setup_key_id` defaults to `''`; `Get` reads the authoritative binding from that column. The migrated table enforces non-null IDs, 32-byte BLOB token hashes, and fixed-width UTC timestamps (`2006-01-02T15:04:05.000000000Z`). Legacy timestamps are converted without losing fractional precision, and text order matches time order for the `(status, expires_at)` index.
- A migrated request without substrate references can retain PENDING, APPROVED, or PROVISIONING only when its device key, roles, issuance lifetime and relevant approval or redemption evidence are valid. An unfinished record without the required evidence needs re-enrollment. **Any existing setup-key or peer reference in data being upgraded goes to LEGACY_RECONCILIATION**; matching local fields do not establish remote ownership. Old cleanup timestamps are audit data only. The owner must verify historical resources independently before any remote action; the ordinary cleaner never acts on quarantined records.
- `mrsn_enrollment_legacy_audit` preserves the original payload and recorded setup-key column separately from live state. Upgrading a v2 database also records its current rows in `mrsn_enrollment_v2_audit`, without overwriting the earlier archive. The service does not use either archive for authorization or cleanup. No migration changes anything on the substrate. Back up the database before upgrading, stop older readers/writers before migrating, and keep archive access restricted with the enrollment database.
- A duplicate `ID` on `Create` returns `ErrConflict`, as `MemoryStore` does. Drivers report the violation with driver-specific error types, so the store does not parse them: after a failed insert it reads the row back, and a row that exists means the insert lost the primary-key race. The limit is that an insert which fails for another reason on an ID that is already taken is reported as a conflict too.
- The swap statement updates only `status` and `payload_json`. `Get` reads the token hash, both timestamps and the key binding from their dedicated columns, so a payload update cannot change those values.

The driver-backed tests in `sqlite_store_test.go` open their databases with `OpenSQLite` and run against a real temporary file: `Init` and its upgrade of an older table, `Create`/`Get` round trip with the token-hash BLOB, duplicate and NULL primary keys, timestamp ordering, the swap guard and its immutable columns, the setup-key binding under a race in the store and through the service, a concurrent `Consume` race through the service, and persistence across close and reopen. `OpenSQLite` itself is covered for its two settings and the defaults it leaves alone, unusable paths, special characters in the path and relative paths. One test keeps a raw `sql.Open` without a busy timeout, to show what the helper prevents.

Run `Init` before serving requests. With `OpenSQLite`, concurrent initializers serialize within the configured busy timeout; an injected database may require an explicit retry if it does not configure a busy timeout. Context-aware store methods, query timeouts and deployment backup/restore testing remain production gates.

## Reading the store
A command that only inspects the store reads it through four additions, used by `mrsn inventory reconcile` ([RECONCILE](RECONCILE.md)):

- `Lister` is a `Store` that also lists every request: the oldest first, two created at the same instant by ID, each the authoritative state as `Get` reads it. It is kept apart from `Store`, because the lifecycle of a request never needs it. `MemoryStore` and `SQLiteStore` have it. In `SQLiteStore` one statement reads every row, ordered by `created_at` and then by ID, inside one read transaction, and each row is decoded and checked by the code `Get` uses: a row that `Get` refuses is an error and never a request left out. `List` reads whatever schema the database has; a reader that needs the current one reads through `ReadCurrent`.
- `OpenSQLiteReadOnly` opens an existing database to read it. It does not create the file, and it changes nothing in the file: `OpenSQLite`, the opener of the service, sets the journal mode to WAL, and this one leaves that as it is, as it leaves the bytes and the modification time of the file. A path without a database is an error that matches `os.ErrNotExist`; a directory is refused. Every write through the connection fails. The directory is not guaranteed to be left as it is: a database in the WAL mode is opened as one, and SQLite creates the two side files that any reader of it uses, `-wal` and `-shm`, next to it, and leaves them there. The reader writes nothing ahead, so they hold no request of their own. Where nothing may be written next to the database, read a copy of it. That the path is a regular file is checked before the database is opened, and the check follows a symbolic link.
- `ReadCurrent` reads every request of a database at the current schema version and fails for any other: without the version marker, at another version, with a request table or an audit table that is not the one the store writes, or without the expiry index. That is the database `Init` leaves alone, and nothing else: on a read-only connection `Init` succeeds exactly on it, which the tests hold the two to. A reader does not upgrade. The checks of the schema and the one statement that reads the rows share one read transaction, so everything it returns is one state of the store: a request that the service changes, adds or removes meanwhile is seen before or after the change, never one row from before the change with another from after it.
- `ValidRecord` tells a record the enrollment lifecycle could have written from one that nothing wrote through the service. A reader that uses stored requests as evidence has to refuse the second kind: the status and the roles of such a record are not evidence. A status nothing knows is refused. A request that ended, or that the migration quarantined, is judged by its status alone, because it authorizes nothing. A request that is pending, approved, provisioning or active has to carry the device, the key and the roles the issue bound it to, and no evidence beyond what its status has reached: an approval has an approver, roles that were all requested and a time before the deadline, a redemption has a time before the deadline, an activation has a time, a bound setup key and a committed peer. Nothing that ends a request, or that cleans up after it, has touched it: no rejection, no revocation and no cleanup time, whoever is named for them. What is refused on a live record is what the service never writes and the migration ends a record for. One thing is not held against a pending, approved or provisioning request: the actor of a transition it never reached, when no time says the transition happened, because the migration keeps such a row. The times of two transitions are not compared with each other. The service takes each from its caller and holds it to the deadline alone, so a service on two hosts, or one whose clock stepped back, can leave an approval stored as earlier than the issue or a redemption earlier than the approval: that is a record the service wrote, and a reader that refused it would refuse a real store for a clock.

One consequence of SQLite's own rules: a transaction that writes nothing can begin on a read-only connection. `Init` is therefore a no-op through `OpenSQLiteReadOnly` on a database that is already at the current version with its expiry index in place, and fails at its first write on any other database. A command must not rely on `Init` failing to tell it that a connection is read-only.

`ReadCurrent` is covered for every database it refuses, with `Init` refusing or wanting to change each of them; for a store the service wrote and for a store `Init` upgraded from each earlier shape, both of which `Init` leaves alone; and for the state an open read keeps while the service writes. `ValidRecord` is covered against records written through the real transitions, including one whose stored times run backwards. `OpenSQLiteReadOnly` is covered for what it creates (nothing, not a side file), for what it changes in the file (nothing), and for what it leaves beside a WAL database.

The raw token is returned once and is never persisted; only its SHA-256 hash is stored, and `TokenHash` is excluded from JSON serialization. The device public key is persisted because `Consume` verifies against it; it is public by design.
