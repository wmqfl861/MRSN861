# MRSN861 — Multi-Region Secure Network

**Selected route: A — self-hosted NetBird Community Edition + MRSN-owned policy/safety layer.**

MRSN is a provider-agnostic zero-trust policy and management layer for 10–30 initial servers in mainland China, Hong Kong, Malaysia and the United States, with future regions configurable. Server OS: Windows 11 Pro, Ubuntu 24 LTS and Ubuntu 26 LTS. Current known dynamic-IP nodes are in mainland China. Administrator clients: Windows, Linux and mobile.

**Status:** Route A selected. Non-privileged foundations are implemented: deterministic policy compiler, fleet inventory, device enrollment state machine, SQLite store, NetBird REST client with a health check, multi-egress selector, firewall migration planner and region registry, behind one `mrsn` command. `mrsn inventory reconcile` checks the inventory against the enrollment records. A first repair pass addressed findings from the [independent code review](docs/09-review/INDEPENDENT-CODE-REVIEW-2026-12-03.md); the [implementation review](docs/09-review/IMPLEMENTATION-REVIEW-2026-12-03.md) tracks follow-up findings and verification. Real-host Phase 0, live NetBird integration and privileged route/firewall mutation remain pending. No production deployment or firewall lockdown is claimed.

## Responsibility split
- NetBird CE: WireGuard overlay, peers, NAT traversal, Relay, client, core groups/policies and supported routing/DNS.
- MRSN: enrollment approval, extensible region policy, deterministic policy compiler, egress authorization/selection, fail-closed domain proxy, firewall safety/rollback, audit and service registry.

MRSN core does not depend on a specific cloud vendor or proprietary provider API. Provider console is only an out-of-band recovery channel. Relay and Internet egress are separate roles.

## Implemented foundations
- `internal/policy`: JSON policy compile/evaluate in layers (deny veto, destination rules by scope and specificity, scoped defaults), compile-time conflict detection including between the groups of one device, destination sets that rules match by ID, inventory-checked scope IDs, and egress actions that carry a backup gateway, a failure mode and an IPv6 mode. In strict mode an egress rule needs a device of its scope that is granted its gateway.
- `internal/inventory`: the reviewed record of the fleet, read by the policy compiler and the egress selector: every device with its region, groups and roles, the egress gateways and their constraints, which device may use which gateway, and the destination sets with the owner's compliance reference.
- `internal/reconcile`: the check that the inventory and the enrollment records agree: every device the inventory gives roles to has one active enrollment request with exactly those roles, and no active device is missing from the inventory. It compares records the caller read for it, in one state of the store; a record the enrollment lifecycle could not have written makes it fail instead of report. It changes nothing.
- `cmd/mrsn`: the command line. `mrsn policy validate` and `mrsn policy evaluate`, `mrsn inventory reconcile`, `mrsn enrollment list`, `mrsn substrate doctor`. `mrsn-policy-check` and `mrsn-substrate-doctor` are kept as the names the CI and the runbooks use.
- `internal/enrollment`: Ed25519 device-key binding and validation at token redemption, one-time tokens, role approval and atomic state transitions. The SQLite store includes a transactional legacy migration; unverified historical peer references are retained for owner review, not used for automatic cleanup.
- `internal/netbird`: HTTPS REST client for peers, groups, policies and setup keys. Cleanup after a failed setup-key creation acts only on the one attempt it can identify exactly and reports an outcome it cannot confirm; a read-only health check is run by `mrsn substrate doctor`.
- `internal/egress`: candidate selector that requires fresh measurements and an explicit source-to-gateway grant, applies hysteresis and minimum dwell, and never falls back to native direct access in IPv6 TUNNEL mode.
- `internal/firewall`: plan-only migration for explicitly inventoried local input paths, with verified absence of the managed table or rule group. Windows plans preserve the original state of individually inventoried public rules.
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
- [Fleet inventory](docs/08-implementation/INVENTORY.md)
- [Inventory against the enrollment records](docs/08-implementation/RECONCILE.md)
- [Enrollment state machine](docs/08-implementation/ENROLLMENT-STATE-MACHINE.md)
- [Egress selector contract](docs/08-implementation/EGRESS-SELECTOR.md)
- [Data-driven region registry](docs/08-implementation/REGION-REGISTRY.md)
- [Firewall migration planner](docs/08-implementation/FIREWALL-PLANNER.md)
- [NetBird adapter](docs/08-implementation/NETBIRD-ADAPTER.md)
- [Independent code review](docs/09-review/INDEPENDENT-CODE-REVIEW-2026-12-03.md)
- [Implementation review](docs/09-review/IMPLEMENTATION-REVIEW-2026-12-03.md)

## Local checks
The module requires Go 1.26.0 or later. CI builds, tests and scans with Go 1.26.11; use a supported, patched toolchain for local development. On Windows, `go test -race` also needs a C compiler (for example MinGW-w64), because the race detector uses cgo.
```bash
go test -race ./...
go vet ./...
go run ./cmd/mrsn policy validate --inventory examples/inventory.json --regions configs/regions.json examples/policy.json
go run ./cmd/mrsn policy evaluate --inventory examples/inventory.json --regions configs/regions.json examples/policy.json examples/context.json examples/destination.json
```
`--inventory` and `--regions` make both policy commands strict: every scope ID in the policy and in the evaluation context must be known, the context must agree with the region and the groups of its device, and every egress rule needs a device of its scope that is granted its gateway. Without them the checks that need the inventory are skipped (the schema, the matchers and the conflicts inside one scope are still checked), the commands say so on stderr, and a rule that matches by destination set cannot be resolved at all. In that mode a rule scoped to an ID that exists nowhere still compiles, and it matches a context that claims the same ID.

To check that the inventory and the enrollment records agree. The enrollment database is read and not changed: the command neither creates it nor upgrades it. It exits with 1 when the two disagree and with 2 when an input cannot be used. Build the command where that difference matters, as in a script: `go run` exits with 1 whenever the command exits with anything but 0, so it does not tell a disagreement from an input that could not be read.
```bash
go build -o mrsn ./cmd/mrsn
./mrsn inventory reconcile --inventory examples/inventory.json --regions configs/regions.json --enrollment-db enrollment.db
echo $?   # 0 the two agree, 1 they disagree, 2 a usage error or an input the command cannot use
```
The last line is for looking at the status of the command in an interactive shell. A script whose own exit status should be the command's does not print it: it captures it (`status=$?`) and exits with it.

To see what the enrollment database holds, as JSON and oldest first; here for one device only. The database is read and not changed. When the reconciliation refuses a record it names it by its request ID, and this shows it with what is wrong with it. With each request comes `evidence`, `valid` or the reason the stored record is refused. `valid` says that the check takes the record; it is not proof of where the record came from:
```bash
./mrsn enrollment list --enrollment-db enrollment.db --device hk-server-02
```

To check a NetBird instance without changing anything on it (the token must belong to an admin or an owner). The exit codes are those of the built command, for the same reason as above: `go run` would report a usage error and a failed check alike:
```bash
NETBIRD_API_TOKEN=... ./mrsn substrate doctor -url https://netbird.example.com
```

`mrsn-policy-check` and `mrsn-substrate-doctor` run the same two commands under the names the CI and the runbooks use. The policy commands do not modify routes/firewalls, call NetBird or proxy traffic.

## Critical constraints
- Pin NetBird; do not use floating latest.
- Do not depend on commercial-only NetBird features.
- NetBird has mixed BSD/AGPL licensing; review before modification or redistribution.
- Actual region reachability, IPv4/IPv6, TCP/UDP relay, dynamic endpoint and console recovery tests are G0 gates.
- Do not close existing SSH/RDP or apply blanket firewall rules until alternate path and out-of-band recovery are proven.
