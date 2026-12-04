# MRSN861 — Multi-Region Secure Network

**Selected route: A — self-hosted NetBird Community Edition + MRSN-owned policy/safety layer.**

MRSN is a provider-agnostic zero-trust policy and management layer for 10–30 initial servers in mainland China, Hong Kong, Malaysia and the United States, with future regions configurable. Server OS: Windows 11 Pro, Ubuntu 24 LTS and Ubuntu 26 LTS. Current known dynamic-IP nodes are in mainland China. Administrator clients: Windows, Linux and mobile.

**Status:** Route A selected. Non-privileged foundations are implemented: deterministic policy compiler, device enrollment state machine, SQLite store, NetBird REST client with a health check, multi-egress selector, firewall migration planner and region registry. The findings of the [independent code review](docs/09-review/INDEPENDENT-CODE-REVIEW-2026-12-03.md) of 2026-12-03 were fixed on 2026-12-04; the [implementation review](docs/09-review/IMPLEMENTATION-REVIEW-2026-12-03.md) tracks the state of every conclusion. Real-host Phase 0, live NetBird integration, privileged route/firewall mutation and a review of those fixes remain pending. No production deployment or firewall lockdown is claimed.

## Responsibility split
- NetBird CE: WireGuard overlay, peers, NAT traversal, Relay, client, core groups/policies and supported routing/DNS.
- MRSN: enrollment approval, extensible region policy, deterministic policy compiler, egress authorization/selection, fail-closed domain proxy, firewall safety/rollback, audit and service registry.

MRSN core does not depend on a specific cloud vendor or proprietary provider API. Provider console is only an out-of-band recovery channel. Relay and Internet egress are separate roles.

## Implemented foundations
- `internal/policy`: JSON policy compile/evaluate in layers (deny veto, destination rules by scope and specificity, scoped defaults), compile-time conflict detection, inventory-checked scope IDs, and egress actions that carry a backup gateway, a failure mode and an IPv6 mode.
- `internal/enrollment`: Ed25519 device-key binding with a signature at token redemption, one-time token, role validation, the lifecycle PENDING → APPROVED → PROVISIONING → ACTIVE (plus REJECTED, EXPIRED and REVOKED), CAS state transitions, and a SQLite store tested on the pinned driver.
- `internal/netbird`: HTTPS REST client for peers, groups, policies and setup keys, with rollback of a failed setup-key create, and a read-only health check run by `cmd/mrsn-substrate-doctor`.
- `internal/egress`: candidate selector that needs current measurements and applies hysteresis and minimum dwell, with fail-closed and explicit IPv6 behavior.
- `internal/firewall`: plan-only migration planner with one model per platform: an MRSN-owned nftables table on Linux, scoped rules plus disabling of the inventoried public rules on Windows.
- `internal/regions`: immutable, configuration-driven region registry (`configs/regions.json`).

These are foundations, not a complete network product. The NetBird REST client has httptest coverage, and its paths and field names were checked against the v0.84.1 source, but it has not been connected to a live self-hosted NetBird instance. The firewall plans have not been executed on any host.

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
- [NetBird adapter](docs/08-implementation/NETBIRD-ADAPTER.md)
- [Independent code review](docs/09-review/INDEPENDENT-CODE-REVIEW-2026-12-03.md)
- [Implementation review](docs/09-review/IMPLEMENTATION-REVIEW-2026-12-03.md)

## Local checks
Go 1.26 or later. On Windows, `go test -race` also needs a C compiler (for example MinGW-w64), because the race detector uses cgo.
```bash
go test -race ./...
go vet ./...
go run ./cmd/mrsn-policy-check validate --inventory examples/inventory.json --regions configs/regions.json examples/policy.json
go run ./cmd/mrsn-policy-check eval --inventory examples/inventory.json --regions configs/regions.json examples/policy.json examples/context.json examples/destination.json
```
`--inventory` and `--regions` make both commands strict: every scope ID in the policy and in the evaluation context must be known. Without them an unknown ID compiles into a rule that never matches, and the commands say so on stderr.

To check a NetBird instance without changing anything on it (the token must belong to an admin or an owner):
```bash
NETBIRD_API_TOKEN=... go run ./cmd/mrsn-substrate-doctor -url https://netbird.example.com
```

The policy CLI does not modify routes/firewalls, call NetBird or proxy traffic.

## Critical constraints
- Pin NetBird; do not use floating latest.
- Do not depend on commercial-only NetBird features.
- NetBird has mixed BSD/AGPL licensing; review before modification or redistribution.
- Actual region reachability, IPv4/IPv6, TCP/UDP relay, dynamic endpoint and console recovery tests are G0 gates.
- Do not close existing SSH/RDP or apply blanket firewall rules until alternate path and out-of-band recovery are proven.
