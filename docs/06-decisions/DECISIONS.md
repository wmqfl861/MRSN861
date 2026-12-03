# MRSN Architecture Decision Records — Route A

## ADR-000 — Select Route A: NetBird Community Edition + MRSN thin layer
**Status: ACCEPTED BY OWNER (2026-12-03).**

Use self-hosted NetBird Community Edition as initial overlay substrate. MRSN owns enrollment approval, region policy, deterministic routing compiler, egress authorization/selection, strict fail-closed proxy, firewall safety/rollback and MRSN audit aggregation. Do not fork NetBird in V1. Use supported APIs/CLI/configuration only.

Proof-of-concept pin: NetBird v0.84.1, subject to security/licensing/compatibility review. Do not use floating latest tags.

Community feature boundary: core networking/access/routing is available; peer approval, traffic-flow event logging/streaming, audit event streaming/notifications and active-active HA require commercial license. MRSN must not depend on those features.

License boundary: mixed licensing; BSD-3-Clause applies to most source, AGPLv3 applies to management/signal/relay/combined server areas. Legal review required before modifications, redistribution or service offering.

Exit strategy: keep a substrate adapter and MRSN-owned policy model so another substrate can be evaluated without rewriting policy semantics.

## ADR-001 — Separate control/data planes
**Status: Baseline.** Controller manages identity/policy; peer traffic does not traverse it.

## ADR-002 — Reuse WireGuard through substrate
**Status: Baseline.** No custom VPN/crypto or custom NAT traversal in V1.

## ADR-003 — Stable identity independent of public IP
**Status: Accepted requirement.**

## ADR-004 — Relay and Egress are separate roles
**Status: Accepted requirement.**

## ADR-005 — Three region groups
**Status: Accepted requirement.** MAINLAND_CHINA, HONG_KONG, OVERSEAS.

## ADR-006 — Per-device multiple egress candidates
**Status: Accepted requirement.**

## ADR-007 — Deterministic policy precedence
**Status: Baseline.** Global safety deny; then DEVICE > GROUP > REGION > GLOBAL; within scope exact domain > longest suffix > longest CIDR > any; equal-precedence conflicting actions fail.

## ADR-008 — IPv4 and IPv6 in V1
**Status: Accepted requirement.**

## ADR-009 — Dynamic endpoints and CGNAT
**Status: Accepted requirement.** Requires permitted outbound controller/relay path.

## ADR-010 — Private DNS and explicit service registry
**Status: Accepted requirement.** V1 PRIVATE_DIRECT only.

## ADR-011 — One logical egress hop
**Status: Baseline.** Relay transport does not count as another egress hop.

## ADR-012 — MRSN thin-layer storage
**Status: Proposed.** SQLite for MRSN metadata at 10–30 nodes; NetBird manages its own store. Review migration/backup.

## ADR-013 — Safe configuration transaction
**Status: Accepted security requirement.** Independent timed rollback and out-of-band recovery.

## ADR-014 — No commercial-only NetBird dependency
**Status: Accepted.** Implement MRSN peer approval and audit independently.

## Open owner decisions
1. Cross-border carrier/transport and compliance conclusion.
2. Admin phone can install overlay client?
3. Destination allowlist and which destinations require fail-closed?
4. Out-of-band console available per host?
5. Windows 11 edition and domain status?
6. Mobile native app vs responsive web?
7. Final controller/relay placement and backup recovery objective?
8. Accept reduced V1: no system-wide protocol/port steering, no active bandwidth probes, PRIVATE_DIRECT only, no Agent self-update or native mobile app?
