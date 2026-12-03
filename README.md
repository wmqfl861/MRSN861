# MRSN861 — Multi-Region Secure Network

**Selected route: A — self-hosted NetBird Community Edition + MRSN-owned policy/safety layer.**

MRSN is a provider-agnostic zero-trust policy and management layer for 10–30 initial servers in mainland China, Hong Kong, Malaysia and the United States, with future regions configurable. Server OS: Windows 11 Pro, Ubuntu 24 LTS and Ubuntu 26 LTS. Current known dynamic-IP nodes are in mainland China. Administrator clients: Windows, Linux and mobile.

**Status:** Route A selected. Non-privileged foundations are implemented: deterministic policy compiler, device enrollment approval state machine, SQLite Store adapter, initial NetBird REST client and multi-egress selector. CI is green on the current development line. Real-host Phase 0, live NetBird integration, privileged route/firewall mutation and independent third-party review remain pending. No production deployment or firewall lockdown is claimed.

## Responsibility split
- NetBird CE: WireGuard overlay, peers, NAT traversal, Relay, client, core groups/policies and supported routing/DNS.
- MRSN: enrollment approval, extensible region policy, deterministic policy compiler, egress authorization/selection, fail-closed domain proxy, firewall safety/rollback, audit and service registry.

MRSN core does not depend on a specific cloud vendor or proprietary provider API. Provider console is only an out-of-band recovery channel. Relay and Internet egress are separate roles.

## Implemented foundations
- `internal/policy`: JSON policy compile/evaluate with deterministic precedence and conflict detection.
- `internal/enrollment`: fingerprint-bound approval, one-time token, role validation, CAS state transitions and SQLiteStore abstraction.
- `internal/netbird`: initial HTTPS REST client for peers/groups/setup keys and revocation operations.
- `internal/egress`: deterministic fixed/automatic candidate selector with fail-closed and explicit IPv6 behavior.

These are foundations, not a complete network product. The NetBird REST client has httptest coverage but has not yet been connected to a live self-hosted NetBird instance. SQLiteStore requires the application to register and pin a maintained SQLite driver and add driver-backed integration tests.

## Documentation
- [Requirements](docs/01-requirements/PRD.md)
- [Architecture](docs/02-architecture/ARCHITECTURE.md)
- [Routing and egress](docs/02-architecture/ROUTING-AND-EGRESS.md)
- [IPv4/IPv6 and dynamic access](docs/02-architecture/IPV6-DYNAMIC-ACCESS.md)
- [Threat model](docs/03-security/THREAT-MODEL.md)
- [Data model](docs/04-interfaces/DATA-MODEL.md)
- [NetBird adapter/API contract](docs/04-interfaces/CONTROL-API.md)
- [Development plan](docs/05-planning/DEVELOPMENT-PLAN.md)
- [Network feasibility](docs/05-planning/NETWORK-FEASIBILITY.md)
- [Architecture decisions](docs/06-decisions/DECISIONS.md)
- [External plan review](docs/07-review/PLAN-REVIEW-2026-12-03.md)
- [Policy compiler contract](docs/08-implementation/POLICY-COMPILER.md)
- [Enrollment state machine](docs/08-implementation/ENROLLMENT-STATE-MACHINE.md)
- [Egress selector contract](docs/08-implementation/EGRESS-SELECTOR.md)
- [Data-driven region registry](docs/08-implementation/REGION-REGISTRY.md)
- [Firewall migration planner](docs/08-implementation/FIREWALL-PLANNER.md)
- [Implementation review](docs/09-review/IMPLEMENTATION-REVIEW-2026-12-03.md)

## Local checks
```bash
go test -race ./...
go vet ./...
go run ./cmd/mrsn-policy-check validate examples/policy.json
go run ./cmd/mrsn-policy-check eval examples/policy.json examples/context.json examples/destination.json
```

The policy CLI does not modify routes/firewalls, call NetBird or proxy traffic.

## Critical constraints
- Pin NetBird; do not use floating latest.
- Do not depend on commercial-only NetBird features.
- NetBird has mixed BSD/AGPL licensing; review before modification or redistribution.
- Actual region reachability, IPv4/IPv6, TCP/UDP relay, dynamic endpoint and console recovery tests are G0 gates.
- Do not close existing SSH/RDP or apply blanket firewall rules until alternate path and out-of-band recovery are proven.
