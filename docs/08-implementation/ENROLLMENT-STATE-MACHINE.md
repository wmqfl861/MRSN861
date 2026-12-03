# Enrollment Approval State Machine

NetBird setup-key registration is not MRSN owner approval. MRSN issues a short-lived one-time token and displays a fingerprint of the device public key. The owner compares the fingerprint with the value displayed locally on the joining device before approval.

Lifecycle: PENDING -> APPROVED -> CONSUMED; PENDING -> REJECTED; APPROVED/CONSUMED -> REVOKED. Expired requests cannot be approved or consumed. The raw token is returned once and never persisted; only SHA-256 token hash is stored. PEER role is mandatory. RELAY, EGRESS and ROUTING_PEER are additional privileged roles and require explicit approval.

The `internal/enrollment` domain package validates requests, generates UUID/token, computes SHA-256 fingerprint/hash, uses constant-time comparisons, approves only matching fingerprints, consumes tokens once, validates roles/expiry and supports reject/revoke.

The Store interface requires atomic compare-and-swap across processes. MemoryStore is test/prototype only; production needs durable transactional storage (e.g. SQLite conditional update). TokenHash is exported to storage adapters but excluded from JSON serialization.

This package does not call NetBird, create setup keys, add peers or revoke substrate peers. Adapter orchestration must occur only after approval and must be idempotent.
