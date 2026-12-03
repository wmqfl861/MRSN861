# MRSN V1.0 — Route A Development Plan

## 1. Strategy and estimate
Route A is selected: NetBird Community Edition substrate plus MRSN thin layer. The external review's 10–15 week estimate is a provisional planning range, assuming 1–2 engineers and successful Phase 0. Actual duration depends on owner decisions, host access, network results and development resources. It is not a guarantee.

Parallel workstreams after interface/schema ownership is defined:
- A: substrate installation, version pin and adapter spike
- B: MRSN policy compiler and policy-as-code
- C: firewall safety/rollback design and test harness
- D: inventory, enrollment approval and audit model
- E: cross-region lab and repeatable network tests

No autonomous subagent runtime is available in this execution environment; work is divided by independent module/file ownership rather than falsely reported as spawned agents.

## 2. Phase 0 — substrate proof and G0 (2–3 weeks provisional)
Deliver host inventory, NetBird CE v0.84.1 pinned test deployment, community feature/API matrix, regional pair tests, IPv4/IPv6, UDP/TCP 443 relay, DNS collision check, Windows 11 sleep/resume, legal/provider review and out-of-band recovery evidence.

G0 requires: every intended host inventoried; actual mainland cross-region route and permitted carrier/transport confirmed; control-plane reachability measured; controller/relay locations selected from evidence; every host has tested out-of-band console or is marked NO-FIREWALL-LOCKDOWN; Community Edition supports required integration without commercial-only dependency; licensing reviewed.

If mainland direct UDP fails, test approved TCP 443 relay or an authorized provider/carrier path. If TCP 443 also fails, mark that region pair unsupported unless a permitted alternative is established. Do not implement an unapproved cross-border bypass. If legal/provider review is unresolved, do not deploy the affected path.

## 3. M1 — overlay online (1–2 weeks provisional)
Deploy pinned NetBird CE; enroll canary nodes across regions; configure groups and default-deny policies; MRSN enrollment gate and fingerprint approval; MRSN CLI and policy repository; emergency management path; backup/restore runbook. SSH/RDP remain publicly unchanged during this milestone.

G1: canary nodes communicate over overlay; unapproved enrollment blocked by MRSN workflow; emergency access tested; substrate revocation tested and measured.

## 4. M2 — default deny and public-surface migration (2–3 weeks provisional)
Additive firewall policy, separate nftables table and Windows named rules; preserve Docker/UFW/Windows policy; independent systemd timer/Windows Task Scheduler rollback; SSH short-lived cert or per-admin keys; RDP native client over overlay; canary rollout and external IPv4/IPv6 scans.

G2: management access verified; external scan shows selected SSH/RDP/database ports closed; invalid firewall config auto-rolls back within owner-approved threshold; no management lockout. Hosts without tested recovery are not locked down.

## 5. M3 — egress and routing (3–4 weeks provisional)
Approved Egress role/candidate registry; region/device/group policy model; deterministic compiler/conflict tests; CIDR routing through supported substrate features; strict fail-closed domain CONNECT/SOCKS proxy bound to overlay only; destination health checks, primary/backup and latency selection; IPv6 block/tunnel/direct declaration; route-loop and open-proxy tests.

G3: precedence vectors pass; unauthorized gateway blocked; fail-closed destinations have no IPv4/IPv6 direct leak; gateway failover meets owner-approved threshold.

## 6. M4 — private names, audit and release (2–3 weeks provisional)
Private DNS integration; explicit PRIVATE_DIRECT service registry; connection-level audit; alert/export; backup restore; signed installation artifacts/SBOM; operations and incident runbooks.

G4: every PRD acceptance criterion has evidence; restore meets owner-approved objective; no unapproved service exposure.

## 7. Test infrastructure from Phase 0
Linux network namespaces, tc netem, Windows 11 VM, IPv4/IPv6 endpoints, CI policy/adapter contract tests, real-host canary matrix.

## 8. V1 simplifications
Keep encrypted overlay, default deny, enrollment gate, multi-egress candidates, region policies, domain/CIDR rules, IPv4/IPv6, dynamic endpoint, private names, connection-level audit, SSH/RDP migration.

Simplify auto selection to health + latency + primary/backup; strict domain fail-closed through explicit proxy; management to CLI + substrate dashboard + read-only MRSN view; service publishing to PRIVATE_DIRECT.

Defer OS-wide protocol/port policy routing, active bandwidth probing, complex weighted scoring, PRIVATE_GATEWAY, public publishing, native mobile app, screen/command recording, Agent self-update, HA control plane and multi-hop egress.
