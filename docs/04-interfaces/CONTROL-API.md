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

Current mrsn-policy-check implements validate/evaluate only. `mrsn substrate doctor` is provided by cmd/mrsn-substrate-doctor as a separate binary until the `mrsn` command exists. `--inventory` and `--regions` make validate/evaluate strict: every scope ID of the policy, and of the evaluation context, must be known.

## 4. Policy artifact
JSON policy in Git. CI checks schema, approved gateway references, precedence conflicts, loops and destination allowlists. A release is an immutable revision with content hash/signature metadata. Rollback creates a new revision; history is not mutated.

## 5. Slow vs fast state
Slow signed state: membership, public keys, groups, ACL, egress roles, routing rules, DNS and service ACL.

Fast authenticated observations: endpoint candidates, peer reachability, health and measurements. Fast updates do not re-sign the entire policy or trigger firewall transaction. Endpoint observation cannot grant membership or roles.

## 6. Enrollment
Device creates an Ed25519 key locally -> one-time MRSN token -> admin sees device ID/OS/region/role/fingerprint -> owner verifies fingerprint -> device proves possession of its key by signing the token redemption -> MRSN provisions via supported substrate API/setup key -> the device registers, MRSN records the peer it observes and deletes the setup key at once -> revocation removes MRSN and substrate access. Do not rely on NetBird commercial Peer Approval.

## 7. Signed MRSN config
Include schema version, target device, monotonic revision, issue/expiry, policy snapshot, hash and MRSN signature. Do not include volatile endpoint observations in signed slow-state envelope.

## 8. Safety
Mutating substrate integration remains disabled until contract tests prove idempotency and rollback. Host firewall tooling uses independent timed rollback. Agent telemetry cannot approve devices or grant roles.


## 9. Enrollment domain implementation
The `internal/enrollment` package implements the MRSN-side request lifecycle:
- Issue a short-lived one-time token (1 minute–24 hours) bound to a device ID and to an Ed25519 public key; the request keeps the key and a SHA-256 fingerprint of it.
- Require mandatory PEER role; RELAY/EGRESS/ROUTING_PEER are additional requested roles.
- Require owner approval with exact fingerprint comparison, and record who approved.
- Redeem the token once against an Ed25519 signature by the device key over `ConsumeMessage(requestID, token)`; the request becomes PROVISIONING.
- Record the peer that registered from what MRSN observes on the substrate, never from the device (`MarkActive`); the request becomes ACTIVE.
- Reject, expire and revoke transitions, each recording its actor. A request touched after its deadline becomes EXPIRED.
- Run a Cleaner hook that removes the substrate resources of a request that was rejected, expired or revoked.
- Require atomic `Store.CompareAndSwap` and `Store.BindSetupKey` semantics; the first setup key recorded for a request wins.

The raw token is returned once and is not persisted. The token hash is excluded from JSON serialization. MemoryStore is test-only. Substrate provisioning must never occur before approval and proof of possession. The signed message is the same for every attempt on a request, so a captured (token, signature) pair can be replayed until the first successful redemption; confidential transport between the device and MRSN is still required.

## 10. Enrollment persistence
The enrollment domain has a Store interface with atomic compare-and-swap and setup-key binding. MemoryStore is test-only. SQLiteStore uses a `database/sql` connection, normally one from `enrollment.OpenSQLite`, and conditional UPDATE by expected status. The pinned driver is `modernc.org/sqlite`, registered by the package; `OpenSQLite` opens the database with a busy timeout and WAL. The application runs `Init` at startup. Backup settings and a restart recovery test are still required before production.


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

An ID used in a path must match `^[A-Za-z0-9_-]{1,128}$` and is sent as is; anything else is rejected before a request is made.

Authentication follows the documented Personal Access Token form `Authorization: Token <token>`. The client requires an HTTPS base origin, applies a 15 s timeout when the injected HTTP client has none, limits response size and rejects cross-origin redirects to avoid credential forwarding. The token is trimmed once, when the client is built. Printing a client or a config with `%v`, `%+v`, `%#v` or `%s` never shows the token; printing a setup key never shows the plain key.

Setup-key creation is a privileged operation and must only be invoked by the enrollment orchestrator after MRSN approval and the device's proof of possession. The orchestrator records the key with `SetSetupKey` and deletes it right after the device has registered, because NetBird setup keys live at least 24 hours. The adapter returns the one-time setup key once; callers must not log or persist the raw key. Group IDs must be pre-existing and approved.

NetBird does not keep setup key names unique. The enrollment orchestrator must therefore put the enrollment request ID into every key name, so that a name belongs to one key: the adapter refuses a name that is already in use, and when a create fails it deletes the key left behind by looking that name up. Every error returns a zero key and states whether this rollback succeeded; `errors.Is(err, netbird.ErrSetupKeyCleanup)` is true when a usable key may still exist and has to be removed by hand.

`Client.CheckHealth` backs `mrsn substrate doctor`. It only reads and verifies four properties: the management server runs the pinned version, no policy is named Default, no policy rule references the All group and no setup key exists. NetBird creates the All group and the Default policy with every account, which lets every peer reach every other peer, so default deny does not hold until that policy is deleted. A property the check cannot evaluate is reported as `unknown`, never as `pass`.

This is an initial REST client, not yet a complete substrate adapter. API compatibility must be verified against the pinned self-hosted NetBird CE v0.84.1 instance. No live NetBird instance was available in this development step. No internal NetBird database is accessed.
