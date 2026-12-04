# Enrollment State Machine

NetBird setup-key registration is not MRSN owner approval. MRSN issues a short-lived one-time token and displays the fingerprint of the device public key. The owner compares the fingerprint with the value displayed locally on the joining device before approval. Nothing on the substrate is created before the owner has approved and the device has proved that it holds the private key.

Lifecycle: `PENDING -> APPROVED -> PROVISIONING -> ACTIVE`, plus the terminal states `REJECTED`, `EXPIRED` and `REVOKED`. `CONSUMED` no longer exists: a consumed token means provisioning has started, not that a peer exists.

## Transitions

| From | Call | To | Recorded on the request |
| --- | --- | --- | --- |
| `PENDING` | `Approve` / `ApproveWithRoles(id, fingerprint, actor)` | `APPROVED` | `approved_at`, `approved_by`, `approved_roles` |
| `PENDING` | `Reject(id, actor)` | `REJECTED` | `rejected_at`, `rejected_by` |
| `PENDING`, `APPROVED` | `Expire(id)`, or any `Approve*` / `Consume` after the deadline | `EXPIRED` | `expires_at` is the time of expiry |
| `APPROVED` | `Consume(id, token, signature)` | `PROVISIONING` | `consumed_at` |
| `PROVISIONING` | `MarkActive(id, peerID)` | `ACTIVE` | `substrate_peer_id`, `activated_at` |
| `APPROVED`, `PROVISIONING`, `ACTIVE` | `Revoke(id, actor)` | `REVOKED` | `revoked_at`, `revoked_by` |
| `REJECTED`, `EXPIRED`, `REVOKED` | `Cleanup(id)` | unchanged | `substrate_cleaned_at` |

- The actor is the identity an approval, rejection or revocation is recorded under. It is required and must not be blank. Every call takes the current time from the caller; nothing reads the clock itself.
- Repeating an applied transition returns the stored request and does not error: the first approver, rejection or revocation stays on record, including when two callers apply the same transition at the same time. `MarkActive` and `SetSetupKey` are repeated only with the same peer or key ID; another value is a conflict.
- Any other call on a state it does not apply to returns `ErrConflict`; on a request that is already `EXPIRED`, `Approve*` and `Consume` return `ErrExpired`. `Consume` is the exception to idempotency: the token is redeemed exactly once, so a second call, even with the same token and signature, returns `ErrConflict`.
- `TokenHash` and `ExpiresAt` are written once, at `Issue`. Transitions change the status, the audit fields and the substrate references only.

## Proof of device key possession (CR-05)

`Issue` binds the request to the device identity (`Input.DeviceID`, required) and to the Ed25519 public key itself: exactly 32 bytes, stored in `device_public_key`. The SHA-256 fingerprint is kept for the approval dialog and nothing else.

`Consume` requires all three of:

1. the raw token, compared in constant time against the stored hash;
2. an Ed25519 signature by the stored public key;
3. over `ConsumeMessage(requestID, token)`, which is `"mrsn-enroll-v1\x00" + requestID + "\x00" + hex(sha256(token))`. The exported helper is the single definition of these bytes; the device signs its output with its private key.

A missing, malformed or wrong signature returns `ErrInvalidSignature` and changes nothing. The token alone, or the token plus the public key, no longer consumes a request.

Residual limitation: the signed message is the same for every attempt on a request. An attacker who captures both the token and a valid signature can replay them until the legitimate device has consumed the request; afterwards the single-use compare-and-swap still rejects every further attempt. Confidential transport between the device and the controller (TLS) is therefore still required. A fresh server nonce per attempt would close the window; it is not implemented because it changes the protocol (an extra round trip and new retry semantics) and only helps when the provisioning response is bound to the device key as well.

The boundary from the review still applies: NetBird peer objects do not expose the WireGuard public key. The MRSN device key and the NetBird peer are bound only by the process, because the one-time setup key is handed out after the signature check and nothing else.

## Device identity and peer binding (CR-10)

- `DeviceID` is asserted by the device at `Issue` and must match `^[A-Za-z0-9_-]{1,128}$`. The owner sees it at approval and can reject it. It is never changed afterwards and `Consume` does not accept one. The package does not check that two requests do not claim the same device ID; the inventory layer has to enforce that when it creates the device record.
- A peer exists only after the device has registered with the setup key, so `Consume` does not take a peer ID. `MarkActive` records the peer that MRSN observed on the substrate, validated against the same pattern. The orchestrator supplies it, never the device.
- `SetSetupKey` records the ID of the setup key the orchestrator created, once the request is `PROVISIONING`. At most one key can belong to a request, and the store decides which one: `BindSetupKey` writes the key only if the request is in that status and has none, in a single statement that is atomic across processes. The first key wins. The same key again is a no-op; any other key, at the same moment or later, returns `ErrConflict`, which tells its caller to delete the key it created. Neither the service nor the swap can change a binding that is on record.

## Expiry

`ExpiresAt` is the issue time plus the TTL (1 minute to 24 hours). A `PENDING` or `APPROVED` request whose deadline has passed becomes `EXPIRED` when anything touches it: `Approve`, `Consume` apply the transition themselves and then return `ErrExpired`, and a sweeper can call `Expire` for requests nobody touches. An explicit `Reject` is the owner's decision and still succeeds after the deadline.

`ExpiresAt` is the validity of the token, not a deadline for provisioning. `PROVISIONING` and `ACTIVE` requests do not expire; the orchestrator must revoke a request whose device never registers (see the provisioning timeout below).

## Substrate orchestration seam (CR-10)

The package has no NetBird imports and makes no substrate calls. It offers three points where an orchestrator attaches:

- `SetSetupKey(id, keyID)` and `MarkActive(id, peerID, now)` record the substrate references. They are visible to the owner and to the cleanup. The setup-key binding is atomic in the store, so two drivers of the same request can never both believe that their key is the one on record.
- `Cleaner` is an interface with one method, `Cleanup(Request) error`. Pass it with `NewService(store, WithCleaner(cleaner))`.
- `ErrCleanupFailed` reports a cleanup that did not succeed.

Every transition into `REJECTED`, `EXPIRED` or `REVOKED` commits the MRSN state first and then calls the cleaner with a copy of the request, including its substrate references. So the device loses its authorization even when the substrate is unreachable. The rules:

- A successful cleanup is recorded in `substrate_cleaned_at`. While that is unset the cleanup is pending: repeating the transition, or calling `Cleanup`, runs the cleaner again. The cleaner must be idempotent because it can run more than once and concurrently for the same request, and it must bound its own calls (it receives no context).
- With no cleaner configured a terminal transition fails with `ErrCleanupFailed` only when the request references a setup key or a peer, which is the case where silence would leave a live key or peer behind.
- `Cleanup(id, now)` is the explicit retry for a request in a terminal state; on any other state it returns `ErrConflict`.

What the orchestrator has to do, in this order:

1. Provisioning a request is driven by exactly one process: the one whose `Consume` call succeeded, or a single recovery sweeper after a restart. The key binding does not depend on this rule (see the limits below); the rule stays because it keeps a second key from being created on the substrate at all, and keeps the substrate steps in order.
2. Create a dedicated isolation group for the request and a one-off setup key whose `auto_groups` contains only that group. Put the request ID into the names of both, so orphans can be found later. Then call `SetSetupKey`. If it fails, delete the key immediately: a conflict means another key is already on record for the request.
3. The device registers and appears in the isolation group. Delete the setup key before anything else, then call `MarkActive` with that peer ID, then move the peer into the groups its `approved_roles` allow. NetBird setup keys live at least 24 hours while the MRSN token lives at most 24 hours, so a key that is not deleted right after registration outlives the request that justified it. The order matters: a crash between the deletion and `MarkActive` leaves a `PROVISIONING` request that the sweeper can finish, whereas a key deleted after `MarkActive` has no request left to remember it.
4. On `REJECTED`, `EXPIRED` and `REVOKED` the cleaner removes the setup key (by the recorded ID, or by name when the crash in step 2 lost the ID), every peer in the isolation group (a peer can register without being recorded, for example when a revoke wins the race against `MarkActive`), and the isolation group itself.
5. Revoke a request that stays in `PROVISIONING` longer than the provisioning timeout.

Limits of the seam, to revisit when the orchestrator is written:

- The setup-key binding is protected by the store, not by the single-driver rule. The rule is still worth keeping: the binding cannot undo a second key that was already created on the substrate, it can only tell the creator of that key to delete it. The other same-status write, the cleanup time, is harmless to repeat: two callers that race only record a success that both happened.
- The isolation-group approach is the review's suggestion. It has not been verified against a real NetBird instance.
- The isolation group is not recorded on the request. The cleaner finds it by the naming rule of step 2.

## Privileged-role approval hardening

An enrollment request may request PEER plus additional roles, but default `Approve` grants only PEER. An authorized owner must call `ApproveWithRoles` to explicitly approve additional requested roles. The approval function rejects roles that were not requested and rejects approval without PEER. The resulting `ApprovedRoles` field is the only role set that the provisioner may map to substrate groups; `RequestedRoles` is never an authorization grant.

## Persistence (CR-16)

The Store interface requires `Create`, `CompareAndSwap` and `BindSetupKey` to be atomic across processes. `MemoryStore` is test/prototype only. `SQLiteStore` takes a `database/sql` connection.

- The pinned driver is `modernc.org/sqlite` (pure Go, no cgo), declared in `go.mod` and registered by this package, so every binary that imports the package links it. `OpenSQLite(path)` returns a configured `*sql.DB`. The application passes it to `NewSQLiteStore` and calls `Init` through an explicit migration or startup step. `NewSQLiteStore` still accepts any `*sql.DB`, for tests or for a connection with other settings.
- `OpenSQLite` sets two things and leaves the rest at the driver's defaults:
  - A busy timeout of 10 seconds. The driver installs none. Without it, concurrent writers fail with `SQLITE_BUSY` instead of waiting for the lock, and a contended race can fail for everyone, so the request stays unconsumed until a caller retries. The single-winner guarantee of the swap holds either way; with the busy timeout every loser gets a clean `ErrConflict`.
  - WAL journal mode, so readers do not block the writer and the writer does not block readers. It requires a database on a local filesystem: every process that uses it has to run on the same host.
  - `synchronous` stays at `FULL`, so every commit is flushed to disk. The store only runs short statements, so that costs nothing.
  - The path is resolved to an absolute one and passed as a `file:` URI, so a `#`, a `%` or a space stays in the file name instead of ending up in the connection parameters. The database is contacted at once, so an unusable path fails in `OpenSQLite` instead of on the first statement.
- `substrate_setup_key_id` is a column that defaults to `''`; `Get` reads the binding from it. `Init` adds the column to a table created before it existed.
- Timestamps are stored as UTC in the fixed-width layout `2006-01-02T15:04:05.000000000Z`, so text order equals time order for the `(status, expires_at)` index and for any "expires before" query.
- `id` is `TEXT PRIMARY KEY NOT NULL`: SQLite accepts NULL in a TEXT primary KEY unless the column is also declared NOT NULL.
- A duplicate `ID` on `Create` returns `ErrConflict`, as `MemoryStore` does. Drivers report the violation with driver-specific error types, so the store does not parse them: after a failed insert it reads the row back, and a row that exists means the insert lost the primary-key race. The limit is that an insert which fails for another reason on an ID that is already taken is reported as a conflict too.
- The swap statement updates only `status` and `payload_json`. The token hash and the expiry live in columns that no swap writes, and `Get` reads both from those columns, so neither can be changed through a payload update.

The driver-backed tests in `sqlite_store_test.go` open their databases with `OpenSQLite` and run against a real temporary file: `Init` and its upgrade of an older table, `Create`/`Get` round trip with the token-hash BLOB, duplicate and NULL primary keys, timestamp ordering, the swap guard and its immutable columns, the setup-key binding under a race in the store and through the service, a concurrent `Consume` race through the service, and persistence across close and reopen. `OpenSQLite` itself is covered for its two settings and the defaults it leaves alone, unusable paths, special characters in the path and relative paths. One test keeps a raw `sql.Open` without a busy timeout, to show what the helper prevents.

Still open before production: schema versioning beyond the one column `Init` adds today, context-aware store methods and query timeouts, and the backup settings of the deployment. Two processes that run `Init` at the same instant on a table that still lacks the column make one of them fail with a duplicate-column error; it succeeds on restart.

The raw token is returned once and is never persisted; only its SHA-256 hash is stored, and `TokenHash` is excluded from JSON serialization. The device public key is persisted because `Consume` verifies against it; it is public by design.
