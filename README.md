# MRSN861 — Multi-Region Secure Network

**Selected route: A — self-hosted NetBird Community Edition + MRSN-owned policy/safety layer.**

MRSN is a zero-trust policy and management layer for a multi-region private network. It targets 10–30 initial servers across mainland China, Hong Kong and overseas regions, with Windows 11, Ubuntu 24.04/26.04 and Windows/Linux/mobile administrator clients.

**Status:** Route A selected; official documentation review completed; actual-host Phase 0 network feasibility remains PENDING. Initial non-privileged policy compiler code is present; CI passed on commit 1b23bf2. Internal second-pass review is recorded; independent third-party review and actual-host G0 tests remain pending. No production deployment or firewall lockdown is claimed.

## Responsibility split

| Capability | Owner |
|---|---|
| WireGuard overlay, peer connectivity, NAT traversal, relay, client | NetBird Community Edition |
| Core groups, policies, Networks/resources, routing primitives | NetBird Community Edition via supported interfaces |
| MRSN enrollment approval and fingerprint confirmation | MRSN thin layer |
| Three-region policy model | MRSN |
| Deterministic route policy validation/compiler | MRSN |
| Egress selection, health checks and fail-closed proxy | MRSN |
| Safe firewall migration, timed rollback and emergency runbook | MRSN |
| MRSN audit aggregation | MRSN |
| Private service registry and service ACL | MRSN, reusing substrate capabilities where suitable |

Relay and Internet egress are separate roles. Do not assume a Relay is an Internet gateway.

## Documentation
- [Requirements](docs/01-requirements/PRD.md)
- [Route A architecture](docs/02-architecture/ARCHITECTURE.md)
- [Routing and egress](docs/02-architecture/ROUTING-AND-EGRESS.md)
- [IPv4/IPv6 and dynamic access](docs/02-architecture/IPV6-DYNAMIC-ACCESS.md)
- [Threat model](docs/03-security/THREAT-MODEL.md)
- [Data model](docs/04-interfaces/DATA-MODEL.md)
- [Adapter/API contract](docs/04-interfaces/CONTROL-API.md)
- [Development plan](docs/05-planning/DEVELOPMENT-PLAN.md)
- [Network feasibility / G0](docs/05-planning/NETWORK-FEASIBILITY.md)
- [Architecture decisions](docs/06-decisions/DECISIONS.md)
- [External review](docs/07-review/PLAN-REVIEW-2026-12-03.md)
- [Policy compiler contract](docs/08-implementation/POLICY-COMPILER.md)
- [Implementation review](docs/09-review/IMPLEMENTATION-REVIEW-2026-12-03.md)

## First implementation

The initial MRSN executable validates and evaluates routing policy without changing host networking:

    go test ./...
    go run ./cmd/mrsn-policy-check validate examples/policy.json
    go run ./cmd/mrsn-policy-check eval examples/policy.json examples/context.json examples/destination.json

It does not modify routes/firewalls, call NetBird APIs, or proxy traffic.

## Critical constraints
- Pin the NetBird version for proof of concept; do not track main/latest.
- Community Edition covers core networking/access/routing. Peer approval, traffic-flow event logging/streaming, audit event streaming and active-active HA are commercial features; MRSN must not silently depend on them.
- NetBird has mixed licensing: BSD-3-Clause for most code and AGPLv3 for key server directories. Review before modifying, redistributing or offering a service based on it.
- Cross-region reachability, destination terms and legal/provider constraints are G0 gates.
- Do not close existing SSH/RDP or apply blanket firewall rules until alternate path and out-of-band recovery are proven.
