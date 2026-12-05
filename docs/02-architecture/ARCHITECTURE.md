# MRSN V1.0 — Route A Architecture

## 1. Decision
MRSN uses self-hosted NetBird Community Edition as initial overlay substrate. MRSN is a thin layer, not a NetBird fork. Pin v0.84.1 for the proof-of-concept matrix, subject to security/compatibility review. Never deploy an unpinned latest image.

## 2. Provider-agnostic design
Core operation must not depend on a specific cloud vendor, vendor SDK, metadata endpoint, proprietary firewall API or DNS API. Use portable OS networking interfaces, standard protocols and documented NetBird interfaces. Provider console is an out-of-band recovery channel, not a runtime dependency. Optional provider adapters may be added later behind interfaces without making them mandatory.

## 3. Responsibility split
NetBird CE: encrypted WireGuard overlay, peer connection negotiation, NAT traversal, relay, client software, core groups/policies, Networks/resources, supported routing and DNS primitives.

MRSN: enrollment approval/fingerprint verification, extensible region registry, policy-as-code/compiler, egress candidate authorization and selection, strict fail-closed domain proxy, host firewall safety/rollback, emergency access runbook, MRSN audit aggregation and service registry conventions.

Use supported NetBird Management APIs, CLI and configuration. Never write directly to its internal database. A versioned adapter isolates MRSN from substrate API changes.

A default NetBird account puts every peer into the `All` group and enables a `Default` policy that lets `All` reach `All`. Before relying on default deny, remove that policy and eliminate `All` references. `mrsn substrate doctor` checks these prerequisites; it does not prove the effective authorization of every peer or resource.

## 4. Control plane
NetBird Management/Signal/Relay remain substrate control services. MRSN controller/CLI stores desired MRSN policy, compiles and validates it, then invokes the adapter. NetBird dashboard is used for substrate functions in V1. MRSN UI is initially read-only plus approval/policy workflow.

Community Edition is sufficient for documented core connectivity/access/routing, but commercial-only features must not be dependencies: peer approval, traffic-flow event logging/streaming, audit event streaming/notifications and active-active HA. MRSN implements its own enrollment approval and audit. Controller is a single instance plus backup/restore in V1; no HA promise.

## 5. Data plane
NetBird peers use WireGuard. ICE/STUN/path discovery and Relay are provided by the substrate. Validate TCP 443 WebSocket and UDP 443 QUIC relay in actual networks. Relay forwards encrypted tunnel data and does not equal Internet Egress. Egress gateways are explicitly approved routing peers with source/destination restrictions. A host can hold both roles only with separate approvals and firewall policy.

## 6. MRSN components
- mrsn command: `mrsn policy` validates/evaluates JSON policy, `mrsn inventory reconcile` checks the inventory against the enrollment records, `mrsn enrollment list` prints the requests of the enrollment store, and `mrsn substrate doctor` is a read-only check that the substrate is in the state MRSN relies on. `mrsn-policy-check` and `mrsn-substrate-doctor` run the same code under the names the CI and the runbooks use. None of them changes a host or, apart from the doctor's reads, contacts a service.
- MRSN policy repository: reviewed, versioned desired state.
- NetBird adapter: supported API/CLI boundary; capability/version detection.
- Enrollment gate: one-time approval, fingerprint check, device-key signature at token redemption and provisioning orchestration.
- Egress selector/proxy: approved candidate selection and fail-closed destination proxy.
- Host hardening tool: additive firewall rules, independent rollback timer and emergency route checks.
- Audit collector: enrollment, policy changes, route decisions, revocation and connection metadata.
- Optional read-only dashboard: substrate state plus MRSN policy status.

## 7. Supported platforms and regions
Server platforms: Windows 11 Pro, Ubuntu 24 LTS and Ubuntu 26 LTS. Current regions: mainland China, Hong Kong, Malaysia and United States. Region identifiers must be data-driven so future regions can be added without source changes. Current known dynamic-IP hosts are in mainland China; dynamic endpoint support remains generic.

## 8. Admin access
Management console defaults to overlay-only reachability. If mobile administrators cannot join overlay, public exposure is a separate owner decision and must use a separate listener, strong re-authentication and restricted access. SSH uses short-lived SSH certificates if feasible, otherwise individual keys; RDP uses native client over overlay. Do not store plaintext server passwords.

## 9. Host firewall
MRSN must not flush or rewrite global firewall state. Linux uses a dedicated, additive nftables table. The planner covers local input only; forwarded management traffic remains blocked from planned migration until its coverage and coexistence with UFW/Docker are verified. Windows uses a named rule group and disables only individually inventoried, enabled public management allow rules. It must not use a blanket block that would override the overlay allow rules. No custom kernel driver is used in V1.

The current planner applies nothing. A future executor must revalidate object ownership and rule state, roll back only its own changes with an independent systemd timer or Windows Scheduled Task, and prove console recovery and rollback per canary before public management access is closed.

## 10. IPv4/IPv6 and dynamic endpoint
Use substrate dual-stack overlay. Keep public endpoints mutable and device identity stable. Dynamic endpoint discovery belongs to NetBird. Validate IPv6 leak behavior separately for every egress policy.

## 11. Private DNS and services
Reuse NetBird DNS/resource functions where suitable. MRSN owns constrained service registry and stable naming. V1 services are explicit PRIVATE_DIRECT records with ACL; no automatic port discovery. Use an owned domain subdomain and DNS-01 certificates where publicly trusted HTTPS is required.

## 12. Outage behavior
NetBird CE peer/control behavior must be measured; do not assume commercial HA. The deployment must retain its last committed policy snapshot and prevent privilege escalation while control is unavailable. Proving backup and restore on the target deployment remains a release gate. Fail-closed egress decisions are local; the firewall planner does not execute host changes.

## 13. Deployment hypothesis
HK controller and HK/US/MY relay candidates are hypotheses, not fixed topology. Phase 0 selects locations from measured connectivity. Provider brands are not part of the architecture.
