# MRSN V1.0 — Route A Development Plan

## 1. Strategy
Route A: NetBird Community Edition substrate plus MRSN thin layer. Provisional planning range is 10–15 engineering weeks for 1–2 engineers after G0, not a guarantee. Calendar time depends on actual host testing, owner decisions and integration results.

The design is provider-agnostic. No cloud vendor account/API is required for core functionality. Host/provider console is used only for out-of-band recovery and is not called by MRSN software.

Parallel workstreams after interface ownership:
- A: pinned substrate deployment and adapter capability spike.
- B: policy compiler and policy-as-code.
- C: cross-platform firewall safety/rollback.
- D: enrollment, inventory, audit and CLI.
- E: cross-region lab and network tests.

Work can be developed in parallel by bounded module/file ownership. This environment does not expose a true independent subagent execution runtime, so no spawned agents are claimed.

## 2. Phase 0 — substrate proof and G0 (2–3 weeks provisional)
Known environment: mainland China, Hong Kong, Malaysia, US; Windows 11 Pro, Ubuntu 24 LTS and Ubuntu 26 LTS; dynamic public IP currently in mainland China; provider consoles are available; provider brands are intentionally abstracted.

Deliver: host inventory, pinned NetBird CE v0.84.1 lab, Community API/CLI capability matrix, region-pair tests, IPv4/IPv6, UDP/TCP 443 relay, dynamic endpoint test, DNS/address collision check, Windows sleep/resume, console recovery drill, licensing review.

G0 requires:
- Every intended host inventoried by region, OS, address family, static/dynamic state and console recovery status.
- Mainland-HK, mainland-US, mainland-MY, HK-US, HK-MY and US-MY paths tested where hosts exist.
- Control-plane reachability and direct/relay behavior measured.
- Controller/relay placement selected from evidence.
- Each cloud console login and recovery procedure tested on a canary; a console being available is not equivalent to recovery being proven.
- Community Edition supports required integration without commercial-only dependency.
- Licensing reviewed.
- Provider-specific APIs are not required; if optional adapters are added, isolate them behind an interface.

If mainland direct UDP fails, test TCP 443 Relay. If TCP 443 also fails, mark the region pair unsupported unless an authorized and technically reachable alternative is established. No provider-specific bypass or undocumented network assumption.

## 3. M1 — overlay online (1–2 weeks provisional)
Deploy pinned NetBird CE; enroll canary nodes across regions; configure groups and default-deny policies; MRSN enrollment gate and fingerprint approval; CLI and policy repository; emergency management path; backup/restore runbook. SSH/RDP remain unchanged during this milestone.

G1: canary overlay connectivity; unapproved enrollment blocked by MRSN workflow; console recovery tested; substrate revocation tested and measured.

## 4. M2 — default deny and public-surface migration (2–3 weeks provisional)
Additive firewall policy, separate nftables table and Windows named rules; preserve Docker/UFW and every existing rule on Linux, where only an MRSN-owned table is added; on Windows disable only the inventoried public management rules; independent systemd timer/Windows Task Scheduler rollback; SSH short-lived cert or per-admin keys; RDP native client over overlay; canary rollout and external IPv4/IPv6 scans.

G2: management access verified; external scan shows selected SSH/RDP/database ports closed; invalid firewall config auto-rolls back within owner-approved threshold; no management lockout. Hosts without tested console recovery are not locked down.

## 5. M3 — egress and routing (3–4 weeks provisional)
Approved Egress role/candidate registry; region/device/group policy model; deterministic compiler/conflict tests; CIDR routing through supported substrate features; strict fail-closed domain CONNECT/SOCKS proxy bound to overlay only; destination health checks, primary/backup and latency selection; IPv6 block/tunnel/direct declaration; route-loop and open-proxy tests.

G3: precedence vectors pass; unauthorized gateway blocked; fail-closed destinations have no IPv4/IPv6 direct leak; gateway failover meets owner-approved threshold.

## 6. M4 — private names, audit and release (2–3 weeks provisional)
Private DNS integration; explicit PRIVATE_DIRECT service registry; connection-level audit; alert/export; backup restore; signed installation artifacts/SBOM; operations and incident runbooks.

G4: every PRD acceptance criterion has evidence; restore meets owner-approved objective; no unapproved service exposure.

## 7. V1 simplifications
Keep encrypted overlay, default deny, enrollment gate, multi-egress candidates, extensible region policies, domain/CIDR rules, IPv4/IPv6, dynamic endpoint, private names, connection-level audit and SSH/RDP migration.

Simplify auto selection to health + latency + primary/backup; strict domain fail-closed through explicit proxy; management to CLI + substrate dashboard + read-only MRSN view; service publishing to PRIVATE_DIRECT.

Defer OS-wide protocol/port policy routing, active bandwidth probing, complex weighted scoring, PRIVATE_GATEWAY, public publishing, native mobile app, screen/command recording, Agent self-update, HA controller and multi-hop egress.
