# MRSN V1.0 — NetBird Adapter and MRSN Control Contract

## 1. Boundary
Integrate with NetBird Community Edition through supported Management API, CLI and documented configuration. Never write directly to NetBird internal SQLite/PostgreSQL tables. Adapter is versioned and capability-aware. A missing Community Edition capability returns UNSUPPORTED; never silently call a commercial-only endpoint.

## 2. Adapter contract
- DetectSubstrateVersion
- DetectCapabilities
- ListPeers / GetPeer
- CreateOrUpdateGroups
- AssignPeerToGroup
- CreateOrUpdateAccessPolicy
- CreateOrUpdateNetworkResource
- CreateOrUpdateRoutingPeer
- RevokePeerOrRemoveMembership
- GetConnectionStatus
- GetNetworkResources

Each operation needs an integration test, idempotency definition and permission check.

## 3. MRSN CLI
- mrsn policy validate <file>
- mrsn policy evaluate <file> <context> <destination>
- mrsn substrate doctor
- mrsn enrollment list/approve/reject
- mrsn policy plan/apply (apply disabled until integration and rollback gates pass)
- mrsn audit export

The `mrsn` command exists: `mrsn policy validate` and `mrsn policy evaluate` (`eval` is the short spelling), `mrsn inventory reconcile`, `mrsn enrollment list` and `mrsn substrate doctor`. `mrsn-policy-check` and `mrsn-substrate-doctor` are kept as the names the CI and the runbooks use, and run the same code. For the policy commands `--inventory` and `--regions` make validate/evaluate strict: every scope ID of the policy, and of the evaluation context, must be known. The context must also agree with the membership of its device, and it is completed from that membership before anything is evaluated. Every egress rule needs a device of its scope that is granted its gateway, and a gateway that accepts the destination set the rule matches by.

`mrsn inventory reconcile` checks that the inventory and the enrollment records agree, and changes nothing in either; see [RECONCILE](../08-implementation/RECONCILE.md). When it refuses a record it names it, by its ID and its device. `mrsn enrollment list --enrollment-db enrollment.db [--device <device ID>]` prints the requests of that database as JSON, the oldest first, each as the store holds it. With each comes `valid`, which says that the check of a stored record takes it, or else what is wrong with it. `valid` is not proof of where a record came from, and an actor is printed because the record names one, not because that transition happened. The command reads the store as the reconciliation does and changes nothing; see [ENROLLMENT-STATE-MACHINE](../08-implementation/ENROLLMENT-STATE-MACHINE.md), "Reading the store".

`mrsn enrollment approve/reject`, `mrsn policy plan/apply` (apply disabled until integration and rollback gates pass) and `mrsn audit export` are not implemented.

## 4. Policy artifact
JSON policy in Git. Current CI validates and evaluates the example with its inventory, checking schema, scope and approved gateway references, conflicts between the groups of a device, and whether each egress rule has a device of its scope that is granted its gateway and a gateway that accepts its destination set. A destination set is a named list of matchers with the owner's compliance reference; rules and gateways refer to it by ID. Whole-fleet loop detection, destination probes and the run-time enforcement of a gateway's sets are release requirements, not guarantees of the current compiler. A release is an immutable revision with content hash/signature metadata. Rollback creates a new revision; history is not mutated.

The inventory is a reviewed file as well ([INVENTORY](../08-implementation/INVENTORY.md)): the devices with their region, groups and roles, the egress gateways and their constraints, the grants that say which device may use which gateway, and the destination sets. It is desired state. The enrollment store holds the evidence of approval. `mrsn inventory reconcile` reports where the two disagree; nothing changes either to make them agree.

## 5. Slow vs fast state
Slow signed state: membership, public keys, groups, ACL, egress roles, routing rules, DNS and service ACL.

Fast authenticated observations: endpoint candidates, peer reachability, health and measurements. Fast updates do not re-sign the entire policy or trigger firewall transaction. Endpoint observation cannot grant membership or roles.

## 6. Enrollment
The device generates an Ed25519 key locally. The owner verifies the fingerprint and selects which requested roles to approve before the device can redeem its one-time token with proof of possession. Redemption enters PROVISIONING, not ACTIVE.

A future orchestrator must persist each setup-key attempt before creation, bind only the key it can account for, and persist the peer identity from trusted substrate observations before moving the peer out of isolation. It must verify key removal and reconcile approved group membership before committing ACTIVE. If the process stops between those steps, it must reconcile the recorded attempt and peer against the substrate, not issue another key blindly. The domain package does not perform those external operations. Do not rely on NetBird commercial Peer Approval.

## 7. Signed MRSN config
Include schema version, target device, monotonic revision, issue/expiry, policy snapshot, hash and MRSN signature. Do not include volatile endpoint observations in signed slow-state envelope.

## 8. Safety
Mutating substrate integration remains disabled until contract tests prove idempotency and rollback. A future host-firewall executor must provide independent timed rollback; the existing planner makes no changes. Agent telemetry cannot approve devices or grant roles.


## 9. Enrollment domain implementation
The `internal/enrollment` package implements the MRSN-side request lifecycle:
- Issue a short-lived one-time token (1 minute–24 hours) bound to a device ID and to an Ed25519 public key; the request keeps the key and a SHA-256 fingerprint of it.
- Require mandatory PEER role; RELAY/EGRESS/ROUTING_PEER are additional requested roles.
- Require owner approval with exact fingerprint comparison, and record who approved.
- Redeem the token once against an Ed25519 signature by the device key over `ConsumeMessage(requestID, token)`; the request becomes PROVISIONING. Redemption rechecks the stored key and its approved fingerprint. Issuance and redemption reject malformed, noncanonical and small-order keys.
- Commit ACTIVE with `MarkActive` only after binding a setup-key ID and completing the external provisioning checks in §6. Supply the peer ID from MRSN's observations on the substrate, never from the device.
- Record the actor for explicit rejection and revocation. Expiry is time-driven; a pending or approved request past its deadline cannot be approved or redeemed.
- Invoke the configured `Cleaner` for verified substrate references on eligible terminal requests. Cleanup is retried separately when its result cannot be confirmed; migration-only legacy references require manual reconciliation.
- Require atomic `Store.CompareAndSwap` and `Store.BindSetupKey` semantics; the first setup key recorded for a request wins. `ErrSetupKeyBindingUnknown` is not a confirmed losing bind; reconcile the existing attempt before deleting a key or continuing provisioning.

The raw token is returned once and is not persisted. The token hash is excluded from JSON serialization. MemoryStore is test-only. Substrate provisioning must never occur before approval and proof of possession. The signed message is the same for every attempt on a request, so a captured (token, signature) pair can be replayed until the first successful redemption; confidential transport between the device and MRSN is still required.

## 10. Enrollment persistence
The enrollment domain has a Store interface with atomic compare-and-swap and setup-key binding. MemoryStore is test-only. SQLiteStore uses a `database/sql` connection, normally one from `enrollment.OpenSQLite`, and conditional UPDATE by expected status. The pinned driver is `modernc.org/sqlite`, registered by the package; `OpenSQLite` opens the database with a busy timeout and WAL. The application runs `Init` as a versioned, transactional migration before serving requests. Back up the enrollment database before upgrading; historical device-reported peer references may require manual reconciliation. Backup/restore and restart recovery of external provisioning remain release gates.


## 11. NetBird Community REST adapter (initial implementation)
Package: `internal/netbird`. Paths and JSON field names are checked against the NetBird source at tag `v0.84.1` (commit `c3cbccc`); details are in `docs/08-implementation/NETBIRD-ADAPTER.md`.

Implemented operations:
- GET `/api/peers`
- GET `/api/groups`
- POST `/api/groups`
- GET `/api/policies`
- DELETE `/api/policies/{id}`
- GET `/api/setup-keys`
- POST `/api/setup-keys` using one-off type, usage_limit=1 and explicit auto_groups
- DELETE `/api/setup-keys/{id}`
- DELETE `/api/peers/{id}`
- GET `/api/instance/version` (read by the health check)
- GET by ID on peers, policies and setup keys (used internally to verify absence after DELETE)

An ID used in a path must match `^[A-Za-z0-9_-]{1,128}$` and is sent as is; anything else is rejected before a request is made. Mutations do not follow redirects. A DELETE is not a guarantee of absence: the adapter verifies the exact resource at the configured management origin. An unconfirmed result must be reconciled, not reported as a successful revocation.

Authentication follows the documented Personal Access Token form `Authorization: Token <token>`. The client requires a trusted HTTPS management origin, bounds response size and rejects redirects that could change a mutation or forward credentials. The token is trimmed once when the client is built. Use the adapter's redacted diagnostics for logging; do not serialize or log raw credentials. Exact timeout, response and diagnostics contracts are documented with the adapter.

Setup-key creation is a privileged operation and must only be invoked by the enrollment orchestrator after MRSN approval and the device's proof of possession. The orchestrator records the key with `SetSetupKey` and deletes it right after the device has registered, because NetBird setup keys live at least 24 hours. The adapter returns the one-time setup key once; callers must not log or persist the raw key. Group IDs must be pre-existing and approved.

NetBird does not enforce uniqueness by name. Prepare a one-off attempt and persist its exact adapter-generated name with the enrollment request before submitting it. Cleanup may act only on a single, exact attempt match, not another key with the same logical label. An empty lookup after an interrupted create does not prove it did not commit. Creation errors return no key; an unknown or unconfirmed outcome must be reconciled using the persisted attempt identity before any retry. See the [adapter contract](../08-implementation/NETBIRD-ADAPTER.md) for error types and operation details.

`Client.CheckHealth` backs `mrsn substrate doctor`. It checks four prerequisites for the account represented by the credentials: the management server runs the pinned version, no policy is named Default, no inspected policy rule refers to the All group and no setup key exists. This is not a proof of effective authorization. An absent or invalid required response is `unknown`, never `pass`.

This is an initial REST client, not yet a complete substrate adapter. API compatibility must be verified against the pinned self-hosted NetBird CE v0.84.1 instance. No live NetBird instance was available in this development step. No internal NetBird database is accessed.
