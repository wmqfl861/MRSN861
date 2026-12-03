# Enrollment Approval State Machine

NetBird setup-key registration is not MRSN owner approval. MRSN issues a short-lived one-time token and displays a fingerprint of the device public key. The owner compares the fingerprint with the value displayed locally on the joining device before approval.

Lifecycle: PENDING -> APPROVED -> CONSUMED; PENDING -> REJECTED; APPROVED/CONSUMED -> REVOKED. Expired requests cannot be approved or consumed. The raw token is returned once and never persisted; only SHA-256 token hash is stored. PEER role is mandatory. RELAY, EGRESS and ROUTING_PEER are additional privileged roles and require explicit approval.

The `internal/enrollment` domain package validates requests, generates UUID/token, computes SHA-256 fingerprint/hash, uses constant-time comparisons, approves only matching fingerprints, consumes tokens once, validates roles/expiry and supports reject/revoke.

The Store interface requires atomic compare-and-swap across processes. MemoryStore is test/prototype only. SQLiteStore is implemented using an injected database/sql SQLite connection, a token-hash BLOB column and conditional UPDATE by expected status. The application must register and pin a maintained SQLite driver, call Init through an explicit migration step, and add driver-backed integration tests before production. TokenHash is available to storage adapters but excluded from JSON serialization. Token consumption re-checks the public key presented by the joining device, so a stolen one-time token cannot bind a different key.

This package does not call NetBird, create setup keys, add peers or revoke substrate peers. Adapter orchestration must occur only after approval and must be idempotent.


## Privileged-role approval hardening
An enrollment request may request PEER plus additional roles, but default `Approve` grants only PEER. An authorized owner must call `ApproveWithRoles` to explicitly approve additional requested roles. The approval function rejects roles that were not requested and rejects approval without PEER. The resulting `ApprovedRoles` field is the only role set that a future provisioner may map to substrate groups; `RequestedRoles` is never an authorization grant.
