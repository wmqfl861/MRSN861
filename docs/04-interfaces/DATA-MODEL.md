# MRSN V1.0 — Thin-Layer Data Model (Route A)

The substrate owns peer identity, peer connectivity, network map and its internal database. MRSN must not duplicate the entire substrate database or write its internal tables. MRSN stores desired state, approval, policy and audit metadata only.

## MRSN entities
- admins: owner/admin identity references and roles.
- admin_authenticators: public WebAuthn/passkey credential metadata; no private key material.
- enrollment_requests: request ID, device UUID, proposed device label, OS, Ed25519 public key and its SHA-256 fingerprint, region, requested and approved roles, token hash, expiry, lifecycle state (PENDING, APPROVED, PROVISIONING, ACTIVE, REJECTED, EXPIRED, REVOKED), actor and time of each approval, rejection and revocation, and the substrate setup-key and peer references. A historical peer reference marked LEGACY_RECONCILIATION is audit data only until independently verified; it cannot authorize enrollment or automatic substrate cleanup.
- devices: MRSN UUID, substrate peer ID reference, label, region, country/provider metadata, platform, lifecycle state, approved roles, policy revision and timestamps.
- device_groups and device_group_memberships: MRSN group definitions and memberships.
- approved_roles: device, role (PEER/RELAY/EGRESS/ROUTING_PEER), approval actor/time and constraints.
- egress_candidates: source device, approved gateway device, priority, health observation and measurement time, and allowed destination sets. Gateway role approval is separate from a source device's authorization to use that gateway.
- destination_sets: versioned domain/CIDR/service selectors and owner approval.
- routing_policies: scope (GLOBAL/REGION/GROUP/DEVICE), scope ID, default action and revision.
- routing_rules: policy ID, selector, protocol/port predicates, action, priority and enabled state. Egress actions record the primary gateway, optional backup, failure mode and IPv6 mode; the rule references the owner's destination approval.
- policy_revisions: immutable revision, content hash, signature metadata, author, reviewer and apply status.
- route_events: route selection changes/failover/recovery, not per-packet decisions.
- network_measurement_aggregates: rolling RTT/loss/health summary; no raw high-volume time series in V1.
- service_registry: explicit service owner, name, protocol, port, access mode, health and ACL reference.
- temporary_grants: subject, resource, allowed operation, expiry, approver and revocation.
- audit_events: actor, action, target, result, timestamp, request ID and redacted metadata.
- substrate_capabilities: pinned substrate version and detected API/features.

## Invariants
- Device UUID is stable and separate from substrate peer ID/public endpoint.
- MRSN approval precedes assigning privileged group or Egress role.
- Substrate peer ID is an adapter reference, not a public API identifier.
- Every Egress role has explicit approval and constraints.
- DNS/service discovery never grants access.
- Policy revisions are immutable; rollback is a new revision.
- No secrets/private keys in database or audit.
- Measurements are aggregated/retained minimally.

## Storage
For 10–30 nodes, use SQLite for MRSN thin-layer state initially, with encrypted backups and migration path. NetBird CE uses its own datastore. Do not force PostgreSQL into the thin layer until concurrency/HA requirements justify it.

## Declarative inventory
`devices`, `device_groups`, `device_group_memberships`, `approved_roles`, `egress_candidates` and `destination_sets` are declared in one reviewed file instead of being written through an API; [INVENTORY](../08-implementation/INVENTORY.md) defines it. It is the source the policy compiler and the egress selector read for scope IDs, memberships, the EGRESS role of a gateway, the grant of a source to use a gateway, and the destinations a gateway forwards to. It records no priority for a candidate: the primary and the backup of a route are the action of the policy rule. The grant of a source is a separate approval from the EGRESS role of the gateway.

The enrollment store keeps the evidence of approval, in SQLite: who approved which roles, after which fingerprint, and which peer was observed. The inventory is the desired state that has to agree with it. `mrsn inventory reconcile` reports where the two disagree, device by device and role by role; it changes neither. Nothing writes the device record when a request becomes ACTIVE: the record is still added to the inventory by hand.


## 2.1 Concrete region registry
Concrete deployment regions are data-driven and separate from the policy classes MAINLAND_CHINA, HONG_KONG and OVERSEAS. Initial codes are CN-MAINLAND, HK, MY and US. Future regions are added through registry configuration, not source changes. Region membership is metadata and never grants access or proves reachability.
