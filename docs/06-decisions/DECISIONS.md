# MRSN Architecture Decision Records

## ADR-001 — Separate control and data planes
**Status: Baseline.** Controller manages identity, policy and coordination. Ordinary peer traffic does not traverse it.

## ADR-002 — Reuse WireGuard
**Status: Baseline.** Use mature implementations and standard TLS/mTLS. Do not invent VPN or cryptographic protocols.

## ADR-003 — Stable identity independent of IP
**Status: Accepted requirement.** Device UUID and key identify the node. Public IPv4/IPv6 endpoints are mutable locators.

## ADR-004 — Relay and Egress are separate roles
**Status: Accepted requirement.** Relay forwards opaque encrypted tunnel packets. Egress forwards authorized Internet traffic. One host may run both only with independent authorization.

## ADR-005 — Three region groups
**Status: Accepted requirement.** MAINLAND_CHINA, HONG_KONG and OVERSEAS. Country/city/provider are metadata. Region assignment is explicit.

## ADR-006 — Per-device multiple egress candidates
**Status: Accepted requirement.** Automatic/manual choice, primary/backup and exclusions.

## ADR-007 — Destination-specific routing
**Status: Accepted requirement.** Domain, IP/CIDR, protocol, port and service selectors. Security deny has priority. Shared CDN and application-managed DNS limitations must be documented.

## ADR-008 — IPv4 and IPv6 in V1
**Status: Accepted requirement.** IPv4-only, IPv6-only and dual-stack; firewall/leak prevention parity.

## ADR-009 — Dynamic endpoints and CGNAT
**Status: Accepted requirement.** IP changes do not change identity. Outbound control/relay allows private/CGNAT access when a permitted path exists. Direct P2P is not guaranteed.

## ADR-010 — Private DNS and explicit service registry
**Status: Accepted requirement.** Stable private names map to overlay identity/service. Explicit service registration and ACL. Public publishing is not a V1 default.

## ADR-011 — One logical egress hop
**Status: Proposed.** V1 uses source -> approved egress -> Internet. Relay transport underneath does not add logical egress hop. No arbitrary multi-hop chain.

## ADR-012 — Modular monolith controller
**Status: Proposed.** Go modular monolith and PostgreSQL; no Kubernetes/Redis/Kafka for initial 10–30 nodes unless evidence requires them.

## ADR-013 — Safe configuration transaction
**Status: Accepted security requirement.** Validate, stage, confirm and rollback route/firewall changes. No production lockdown before recovery validation.

## Open decisions
1. Controller location and HA strategy.
2. Private DNS suffix and resolver model.
3. Public DNS provider integration in V1 or later.
4. Exact ICE/STUN/relay implementation and license review.
5. Windows Agent packaging/driver distribution.
6. Mobile responsive web vs native app.
7. CA/signing-key protection and recovery.
8. Overlay IPv4/IPv6 range and LAN collision handling.
9. Egress log retention and privacy.
10. Cross-region deployment, provider and legal constraints.
