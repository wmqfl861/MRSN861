# MRSN Implementation Review — 2026-12-03

## Review status
**Internal second-pass review: completed. Independent third-party code review: pending.** This review is not represented as an external/subagent review. No privileged networking integration was reviewed because none has been implemented.

Reviewed commit: 1b23bf2fa70ec941bc0b2d2efe48a141dd2b43ed

## Scope
- Go policy model/compiler/evaluator
- CLI JSON input and output
- Unit tests and sample policy
- GitHub Actions workflow
- Route A architecture/requirements/plan consistency

## Verification evidence
GitHub Actions run for the reviewed commit:
https://github.com/wmqfl861/MRSN861/actions/runs/47107912993

Observed result: SUCCESS.
Steps passed:
- gofmt
- go vet ./...
- go test -race ./...
- sample policy validation

The same implementation was also exercised locally with go test, go vet, policy validation and sample evaluation.

## Findings

### R-01 — No privileged network mutation
**Status: PASS / intentional boundary.** The compiler and CLI do not call NetBird, modify routes, change firewall rules or forward traffic. This is appropriate for the first increment.

### R-02 — Deterministic precedence
**Status: PASS for implemented semantics.** Global matching deny is a veto. Ordinary scope order is device > group > region > global; within scope, exact domain > suffix > longest CIDR > any. Equal-rank/equal-specificity conflicting actions return an error. Tests cover device-vs-region, global deny, conflicts, wildcard apex behavior and longest-prefix selection.

### R-03 — Gateway allowlist
**Status: PASS for static policy input.** Egress actions must reference an approved gateway; default egress is rejected. Runtime role approval and source-to-gateway authorization are not yet integrated and remain future adapter requirements.

### R-04 — Malformed JSON/domain handling
**Status: IMPROVED.** CLI uses strict JSON decoding and rejects unknown fields/trailing JSON values. Invalid destination domains return an evaluation error when a domain rule is evaluated, rather than silently becoming a non-match and falling through to direct.

### R-05 — Group membership conflict
**Status: PARTIAL BY DESIGN.** Multiple matching group rules with equal precedence and different actions are rejected during evaluation. Static policy validation cannot detect this for all devices without a resolved device/group inventory. The future plan/apply stage must evaluate every enrolled device context before publishing a revision.

### R-06 — Domain-routing limits
**Status: NOT IMPLEMENTED.** The caller supplies the hostname. No DNS interception, DoH detection, CDN disambiguation or proxy enforcement exists. Do not use this evaluator as proof that system-wide domain routing is enforced.

### R-07 — Fail-closed defaults
**Status: CONFIGURATION-DEPENDENT.** The sample policy uses default direct. This is only a demonstration. Production policies must explicitly use default deny or catch-all fail-closed rules for sources/destination classes that must not leak direct. A later schema revision should encode destination failure mode and IPv6 behavior explicitly.

### R-08 — Loop detection
**Status: NOT IMPLEMENTED.** The current compiler models a single egress action but does not yet have a gateway topology graph. The adapter/apply stage must reject self-egress, recursive default-route and A-to-B-to-A paths before any route is installed.

### R-09 — IPv6 egress enforcement
**Status: NOT IMPLEMENTED.** The current compiler accepts IP/CIDR selectors but has no per-rule IPv6 action (block/tunnel/direct) and does not install routes. This remains a P0 requirement before any production egress deployment.

### R-10 — NetBird integration
**Status: NOT IMPLEMENTED.** No NetBird API adapter, setup-key workflow, peer revocation integration or capability detection exists. No direct writes to NetBird internal storage are allowed.

## Release recommendation
The policy compiler foundation is suitable for continued non-privileged development after the successful CI run. It is **not production-ready for route application**. Before enabling apply:
1. Add device/group inventory-aware whole-fleet conflict validation.
2. Add explicit failure-mode and IPv6 action fields.
3. Add gateway topology and loop checks.
4. Add signed policy revision and rollback.
5. Add NetBird adapter contract tests against the pinned Community Edition.
6. Add integration and negative tests on actual hosts.
7. Obtain independent third-party review of policy, adapter and firewall code.

## Phase 0 status
**G0 remains PENDING.** Official NetBird documentation review is not a substitute for actual host testing. Cross-region connectivity, legal/provider approval, host inventory and per-host recovery evidence have not been supplied or tested in this work session. No production firewall lockdown or cross-border route deployment has been performed.


---

# Addendum — Enrollment state machine review

Reviewed implementation commit: `881d7e46d0beb4a472ad04a59fd8ad4ee473a501`

## Scope
- `internal/enrollment` request lifecycle
- one-time token handling
- public-key fingerprint binding
- Store compare-and-swap contract
- race and negative tests

## Findings

### E-01 — One-time token storage
**PASS.** A 256-bit random token is returned to the issuer once. Only its SHA-256 hash is retained in the request. The hash field is excluded from JSON serialization.

### E-02 — Device key binding
**PASS after hardening.** Approval requires exact fingerprint confirmation. Token consumption also re-hashes the public key presented by the joining device and compares it to the approved fingerprint. A stolen token alone cannot bind a different public key through this service API.

### E-03 — Role escalation
**PASS for request validation.** PEER is mandatory. Only PEER, RELAY, EGRESS and ROUTING_PEER are accepted. Additional roles are requests only; this package does not grant substrate privileges. Production approval UI must show and explicitly approve each privileged role.

### E-04 — Single-use race
**PASS for the Store contract and MemoryStore.** Consumption uses compare-and-swap from APPROVED to CONSUMED. Concurrent test verifies only one caller succeeds. Production storage must implement this operation transactionally across processes.

### E-05 — Durable persistence
**NOT IMPLEMENTED.** MemoryStore is test/prototype only. A production SQLite-backed Store, migrations, encrypted backup and restart recovery are still required before real enrollment.

### E-06 — NetBird orchestration
**NOT IMPLEMENTED.** No setup-key creation, peer provisioning, group assignment or substrate revocation is performed. Adapter integration must be idempotent and only occur after owner approval. Rejected/expired requests must never provision a peer.

### E-07 — Expiration and cleanup
**PARTIAL.** Expired requests cannot be approved or consumed, but no background cleanup/EXPIRED state transition exists yet. Add bounded retention and cleanup before production.

## Verification
GitHub Actions for commit `881d7e46d0beb4a472ad04a59fd8ad4ee473a501` passed:
- gofmt (existing workflow scope at that commit)
- go vet ./...
- go test -race ./...
- sample policy validation

A later CI workflow update expands gofmt to all Go files; verify that run before treating the newest branch head as green.

## Release recommendation
The enrollment package is suitable as a domain-logic foundation only. It is not production enrollment until a durable Store, API/CLI integration, NetBird adapter, provisioning rollback, audit events and end-to-end enrollment tests are complete.

## Environment update
The owner confirmed current regions (mainland China, Hong Kong, Malaysia, US), Windows 11 Pro, Ubuntu 24 LTS/26 LTS, mainland China dynamic-IP nodes, provider-console availability and a provider-agnostic requirement. Console recovery still requires a per-canary login/rollback drill. Actual network G0 remains pending.


### E-08 — SQLite Store implementation
**Status: CODE PRESENT; DRIVER-BACKED INTEGRATION PENDING.** SQLiteStore uses a caller-supplied database/sql connection, stores the token hash in a separate 32-byte BLOB, excludes it from request JSON, and uses conditional UPDATE on expected status for atomic state transitions. The application must select/pin a maintained SQLite driver and run integration tests for schema migration, restart persistence, CAS races and backup/restore. No driver is bundled at this stage.


### E-09 — SQLiteStore code review
**Status: PASS WITH PRODUCTION GAPS.** A single conditional UPDATE compares the expected state and changes payload/status/token hash atomically. Token hash is stored separately as a 32-byte BLOB and is not exposed in request JSON. The database connection and driver are injected, preserving provider independence.

Remaining work:
- select and pin a maintained SQLite driver in the application;
- add driver-backed integration tests for Init, restart persistence, CAS races and backup/restore;
- add schema versioning/migration rather than relying only on CREATE TABLE IF NOT EXISTS;
- define SQLite journal, synchronous and backup settings for the target deployment;
- add context-aware Store methods and bounded query timeouts before service/API integration.

CI for commit `0138f732e8a2ba8386a8be8778a998379e27b1a7` passed gofmt across all Go files, go vet, race-enabled tests and sample policy validation.

The enrollment implementation remains a domain/storage foundation. It is not yet connected to a running MRSN API or NetBird.


---

# Addendum — NetBird REST client review

Implementation package: `internal/netbird`.

## Scope
- HTTPS origin validation
- Personal Access Token authentication header
- peer/group listing
- group creation
- one-off setup key creation
- setup key and peer deletion
- response size limits and redirect handling

## Findings

### N-01 — Authentication and transport
**PASS for client-side safeguards.** Uses documented `Authorization: Token` authentication, requires HTTPS, limits response body size and rejects cross-origin redirects to avoid forwarding credentials.

### N-02 — One-off setup key
**PASS for request construction.** Creates one-off keys with usage limit 1 and explicit auto-assigned groups. Expiry is bounded to the documented API range. Callers must only invoke after MRSN owner approval; the adapter itself does not implement that orchestration.

### N-03 — Supported API boundary
**PASS by design.** Uses documented REST resources and does not access NetBird internal database tables.

### N-04 — Live compatibility
**NOT VERIFIED.** Tests use httptest TLS fixtures. No live pinned NetBird CE v0.84.1 instance was available. API compatibility, setup-key response shape, permissions and peer deletion behavior require a real self-hosted integration test.

### N-05 — Incomplete adapter
**PARTIAL.** No update peer/group membership, policies, networks/resources, route management, capability detection or idempotent reconciliation yet. No MRSN orchestration service invokes the client.

## Verification
CI for the latest code commit is expected to run gofmt, go vet, race-enabled tests and sample policy validation. This review does not claim a live NetBird integration test or independent third-party audit.


---

# Addendum — Egress selector review

Implementation package: `internal/egress`.

## Findings
- **PASS:** Candidate eligibility requires approved, enabled, healthy, reachable gateway and explicit destination allowlist.
- **PASS:** Fixed mode honors configured primary then ordered backups.
- **PASS:** Automatic/policy mode uses deterministic ranking by latency, loss, load and stable ID.
- **PASS:** Fail-open only selects direct when explicitly permitted.
- **PASS:** IPv6 requires explicit BLOCK/TUNNEL/DIRECT policy; BLOCK cannot be bypassed by fail-open; TUNNEL requires gateway IPv6 capability.
- **PASS:** Invalid telemetry (NaN, infinity, negative values and invalid percentages) is excluded.
- **NOT IMPLEMENTED:** Measurement collection, destination probes, OS route application, gateway ACL enforcement, loop detection and connection migration. This package is a pure selector and is not an operational routing engine.

Independent third-party review remains pending.


Latest CI verification for the egress selector and NetBird client commit `f54dc2ab720997e595efc93f15aafa0593c390bf` passed:
https://github.com/wmqfl861/MRSN861/actions/runs/47114210530

The CI workflow formats all Go files, runs `go vet ./...`, `go test -race ./...` and validates the sample policy. This is automated CI evidence, not an independent third-party review or live-host integration evidence.


### E-10 — Requested roles versus granted roles
**PASS AFTER HARDENING.** Enrollment requests now distinguish `RequestedRoles` from `ApprovedRoles`. The default approval path grants PEER only. Additional privileged roles require explicit `ApproveWithRoles`, must be present in the original request, and PEER remains mandatory. A future NetBird provisioner must map only `ApprovedRoles` to substrate groups. This prevents a device from self-granting EGRESS/RELAY by merely requesting those roles.

CI for the commit containing this change is pending at the time this review note is authored; do not treat this addendum as a passed test until the workflow completes.


---

# Addendum — Privileged role approval and region registry review

## E-10 — Requested roles versus granted roles
**PASS AFTER HARDENING.** Enrollment requests distinguish `RequestedRoles` from `ApprovedRoles`. Default approval grants PEER only. Additional privileged roles require explicit `ApproveWithRoles`, must have been requested, and PEER remains mandatory. A future provisioner must map only `ApprovedRoles` to substrate groups.

## G-01 — Data-driven region registry
**PASS for registry validation and lookup tests.** The `internal/regions` package separates concrete region codes from policy classes. Seed data includes mainland China, Hong Kong, Malaysia and US; future region additions are configuration-driven. Duplicate codes, ambiguous aliases, unknown JSON fields and invalid policy classes are rejected. The registry does not assert connectivity or grant access.

## Verification
CI for role-approval commit `8a4fe9aeea7d793343891e16baf0da1bc8f00efc` passed gofmt, go vet, race-enabled tests and sample policy validation. Region registry CI will be recorded after its commit completes.


### G-02 — Region identity validation hardening
Country codes are now restricted to two uppercase ASCII letters (ISO alpha-2 shape), not merely two arbitrary characters. A negative test covers malformed country codes. This validates syntax only; it does not attempt to maintain a geopolitical country catalogue.


---

# Addendum — Firewall planner and region registry hardening

## F-01 — Firewall migration safety
**PASS for non-mutating plan generation.** Planner requires verified overlay connectivity, tested console recovery, explicit dual-stack overlay CIDRs, management ports and exact existing public firewall rule IDs. It proposes adding MRSN-owned overlay allow rules and disabling only inventoried public management rules. Rollback removes only MRSN-owned rules and re-enables exact pre-existing rules. No commands are generated or executed; ApplyEnabled remains false.

## F-02 — No global firewall mutation
**PASS by design.** The planner does not flush firewall state, change default policies or call provider APIs. Real nftables/Windows executor, systemd/Task Scheduler rollback and UFW/Docker coexistence are not implemented.

## G-03 — Region registry immutability
**PASS after hardening.** Add now copies the caller-provided alias slice, preventing post-registration mutation. Add validates country-code syntax consistently with initial registry loading.


## CI finding and correction — region Add validation
The first CI run for firewall planner commit `78d594253c16a43c8ff3879c8c0074f86d470e51` failed because `Registry.Add` checked only country-code length while `Registry.New` checked the full alpha-2 syntax. The failing negative test exposed the inconsistency. The Add path is now changed to call the same `validCountryCode` validator and stores a defensive copy of alias slices. The failing CI run is retained as evidence; a new CI run on the correction commit is required before claiming green.


## Corrected build verification
Commit `54308ede6d0fa1d71163b33d40bf73cc33373ba5` passed GitHub Actions run:
https://github.com/wmqfl861/MRSN861/actions/runs/47121758165

Passed steps: gofmt all Go files, go vet ./..., go test -race ./..., and sample policy validation. The prior failing run remains in history and the correction is documented above.
