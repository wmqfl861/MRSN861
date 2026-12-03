# MRSN V1.0 — Initial Logical Data Model

This is a logical baseline, not a final SQL migration. Final indexes, constraints and retention depend on query patterns and operational review.

## 1. Administration
**users:** id, username, status, timestamps.
**admin_authenticators:** id, user_id, WebAuthn credential public metadata, created/revoked timestamps.
**admin_devices:** id, user_id, name, platform, status, enrolled/last-seen/revoked.
**admin_sessions:** id, user_id, admin_device_id, created/expiry/revoked/last-seen.

Do not store passkey private material.

## 2. Devices and endpoints
**servers:** stable UUID, name, region, country/city/provider, OS family/version/architecture, lifecycle state, overlay IPv4/IPv6, enrollment/last-seen, config version.

**device_credentials:** server_id, credential type, public key/certificate metadata, serial, validity, status and revocation. Never store device private keys.

**network_interfaces:** server_id, interface name/type, local IPv4/IPv6, IPv6 prefix, route metadata, observation time.

**network_endpoints:** server_id, family, address, port, transport, scope, observation source, reachability, priority, last-seen, expiry, endpoint version.

**endpoint_history:** server, previous/current endpoint snapshot, observed time, change reason and authenticated update ID.

**nat_profiles:** server, observed NAT characteristics, UDP mapping behavior, inbound reachability, detection method, confidence and expiry.

## 3. Roles and connectivity
**network_roles:** server, role (PEER/RELAY/EGRESS/ROUTING_PEER), approval and constraints.

**network_peers:** source/destination server, allowed state, peer key version, status.

**relay_nodes:** server, region, endpoint refs, capacity and health.

**relay_candidates:** source server, relay server, priority, enabled state, constraints and quality.

## 4. Egress and routing
**egress_nodes:** server, status, capabilities, egress address metadata, capacity and health.

**egress_candidates:** source server, egress node, priority, enabled state, destination classes and failover order.

**routing_policies:** scope (GLOBAL/REGION/DEVICE/GROUP), scope ID, mode, default egress, failure mode, version and status.

**routing_rules:** policy, priority, matcher type/value, protocol, port, action, egress, failure mode and description.

**network_measurements:** source/target, RTT, loss, jitter, throughput, load, sample count, observed/expiry.

**route_decisions:** source, destination descriptor, selected path/egress, policy version, score/explanation and time.

**route_events:** decision, event type, old/new path, reason and time.

## 5. DNS and services
**private_dns_records:** FQDN, record type, target server/service, overlay target, TTL, version, status and expiry.

**service_registry:** service UUID, owner server, name/FQDN, protocol, local bind/port, access mode, health and enabled state.

**service_access_policies:** service, source device/group, protocol/port, action, expiry and creator.

**service_sessions:** service, source device/admin device, start/end, result and traffic metadata.

## 6. Configuration and audit
**enrollment_tokens:** token hash, platform/region/role constraints, creator, expiry, consumed time and approval state.

**agent_config_versions:** server, version, config hash/signature metadata, created/applied, status and rollback reference.

**audit_logs:** actor, action, target, result, timestamp, request ID and redacted details.

## 7. Invariants
- Server UUID is stable; public IP is never a primary identity.
- A server may have multiple roles, each independently approved.
- Relay and egress are separate permissions.
- A route cannot reference an unapproved egress.
- Private DNS references stable overlay identity/service, not dynamic public IP.
- A service requires explicit registration and ACL.
- Every applied config references a signed version.
- Revoked credentials cannot authorize new access.
- Secrets and private keys never enter audit logs.

## 8. Retention
Define separate retention for endpoint history, measurements, route decisions, service sessions and admin audit. Collect only operational metadata needed for security and diagnostics; do not inspect application payload by default.
