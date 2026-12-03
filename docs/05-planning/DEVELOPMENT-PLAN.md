# MRSN V1.0 — Development Plan

## 1. Strategy
Build in dependency order. Validate real network paths and recovery before broad firewall changes. Initial planning estimate is 8–12 engineering weeks, subject to team size, actual network results and integration complexity. It is not a measured commitment.

Workstreams:
- Control plane and identity
- Cross-platform Agent
- WireGuard peer connectivity
- NAT traversal and Relay
- Access policy and firewall safety
- Egress gateway and routing
- IPv4/IPv6 and dynamic endpoints
- Private DNS and service publishing
- Web management and remote access
- Security, testing, packaging and operations

Parallel development begins only after interface contracts and file/module ownership are explicit.

## 2. Phase 0 — feasibility and design validation
Deliver region-pair matrix, platform compatibility, WireGuard/relay prototype, IPv6/MTU findings, controller reachability, recovery method and threat-model review.

Test mainland-HK, mainland-US, mainland-Malaysia, HK-US, HK-Malaysia and US-Malaysia in both relevant directions. Test IPv4/IPv6, UDP/TCP, NAT, dynamic endpoint changes, destination reachability and controller outage.

Exit gate: do not apply production firewall lockdown until management and out-of-band recovery are verified.

## 3. Phase 1 — identity and encrypted overlay
Controller skeleton, PostgreSQL, admin auth foundation, enrollment approval, device UUID/key generation, certificate lifecycle, overlay allocation, WireGuard management on Linux/Windows, peer status.

Exit: supported OS enroll/revoke; encrypted peers work in tested cases; identity survives endpoint change.

## 4. Phase 2 — endpoint discovery and Relay
IPv4/IPv6 discovery, authenticated endpoint update, NAT observation, path discovery, Relay service/client, multiple relay candidates, health measurements, controller outage behavior.

Exit: direct preferred; relay fallback works for documented restrictive NAT; relay cannot decrypt payload; stale endpoint replay rejected.

## 5. Phase 3 — zero-trust policy and safe operations
Default-deny ACL, device/group/service selectors, local firewall enforcement, IPv4/IPv6 parity, signed config, staged apply/rollback, isolation/revocation and audit.

Exit: unauthorized flows blocked; invalid config rolls back; IPv6 cannot bypass; revoked device cannot gain new access.

## 6. Phase 4 — multi-egress routing
Egress role/gateway, source-specific authorization, direct/fixed/automatic/policy modes, candidate management, region policies, destination matching, explainable scoring, hysteresis, failover, loop prevention and simulation.

Exit: multiple candidates per source; deterministic rules; unauthorized gateway blocked; failover follows policy; no route loops.

## 7. Phase 5 — private DNS and dynamic services
Stable private namespace, device/service records, dynamic endpoint registry, explicit service registration, TCP/UDP, private HTTP(S) gateway, service ACL/health/audit.

Exit: names survive public IP changes; unregistered services inaccessible; DNS does not bypass ACL; CGNAT node works through approved relay when outbound connectivity exists.

## 8. Phase 6 — management UI and release
Responsive UI, inventory, regions, topology, relay/egress management, route/service policy UI, SSH/RDP, mobile essentials, signed packages, upgrade/rollback, runbooks.

Exit: all acceptance criteria pass; security review and recovery exercise completed; release artifacts and SBOM published.

## 9. Quality gates
Each phase requires unit, integration, negative security, failure/recovery and platform tests; documented limitations; independent review for security-sensitive changes. Compilation alone is not acceptance.

## 10. Provisional resource targets
Linux Agent idle memory target 30–80 MB; Windows Agent 40–100 MB. Controller 1–2 vCPU and 1–2 GB RAM may suffice for a small fleet. Relay sizing depends primarily on throughput and concurrent sessions. Measure before making guarantees.
