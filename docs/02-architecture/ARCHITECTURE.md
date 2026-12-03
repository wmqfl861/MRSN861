# MRSN V1.0 — Route A Architecture

## 1. Decision
MRSN uses self-hosted NetBird Community Edition as the initial overlay substrate. MRSN is a thin layer, not a NetBird fork. Pin v0.84.1 for the first proof-of-concept matrix; re-evaluate the pin after security and compatibility review. Never deploy an unpinned latest image.

## 2. Responsibility split
NetBird CE: encrypted WireGuard overlay, peer connection negotiation, NAT traversal, relay, client software, core groups/policies, Networks/resources, supported routing and DNS primitives.

MRSN: enrollment approval/fingerprint verification, three-region model, policy-as-code/compiler, egress candidate authorization and selection, strict fail-closed domain proxy, host firewall safety/rollback, emergency access runbook, MRSN audit aggregation, service registry conventions.

Use supported NetBird Management APIs, CLI and configuration. Never write directly to its internal database. A versioned adapter isolates MRSN from substrate API changes.

## 3. Control plane
NetBird Management/Signal/Relay remain substrate control services. MRSN controller/CLI stores desired MRSN policy, compiles and validates it, then invokes the adapter. NetBird dashboard is used for substrate functions in V1. MRSN UI is initially read-only plus approval/policy workflow.

Community Edition is sufficient for documented core connectivity/access/routing, but commercial-only features must not be dependencies: peer approval, traffic-flow event logging/streaming, audit event streaming/notifications and active-active HA. MRSN implements its own enrollment approval and audit. Controller is a single instance plus backup/restore in V1; no HA promise.

## 4. Data plane
NetBird peers use WireGuard. ICE/STUN/path discovery and Relay are provided by the substrate. Current self-hosted docs describe Relay on TCP 443 (WebSocket) and UDP 443 (QUIC); validate both in Phase 0. STUN may require UDP 3478 in the selected deployment. Keep port exposure minimal and provider-specific.

Relay forwards encrypted tunnel data and does not equal Internet Egress. Egress gateways are explicitly approved routing peers with source/destination restrictions. A host can hold both roles only with separate approvals and firewall policy.

## 5. MRSN components
- mrsn-policy-check: validate/evaluate JSON policy; no privileged networking.
- MRSN policy repository: reviewed, versioned desired state.
- NetBird adapter: supported API/CLI boundary; capability/version detection.
- Enrollment gate: one-time approval, fingerprint check and provisioning orchestration.
- Egress selector/proxy: approved candidate selection and fail-closed destination proxy.
- Host hardening tool: additive firewall rules, independent rollback timer and emergency route checks.
- Audit collector: enrollment, policy changes, route decisions, revocation and connection metadata.
- Optional read-only dashboard: substrate state plus MRSN policy status.

## 6. Admin access
Management console defaults to overlay-only reachability. If mobile administrators cannot join overlay, public exposure is a separate owner decision and must use a separate listener, strong re-authentication and restricted access. SSH uses short-lived SSH certificates if feasible, otherwise individual keys; RDP uses native client over overlay. Do not store plaintext server passwords.

## 7. Host firewall
MRSN must not flush or rewrite global firewall state. Linux: additive dedicated nftables table/chains, account for input and forward paths, coexist with UFW/Docker and preserve existing rules. Windows: named firewall rule group; WFP only if supported user-mode filtering suffices, no custom kernel driver in V1. Every change uses an independent systemd timer/Windows Scheduled Task rollback and out-of-band recovery.

## 8. IPv4/IPv6 and dynamic endpoint
Use substrate dual-stack overlay. Keep public endpoints mutable and device identity stable. Dynamic endpoint discovery belongs to NetBird. MRSN consumes peer identity and health through supported interfaces. Validate IPv6 leak behavior separately for every egress policy.

## 9. Private DNS and services
Reuse NetBird DNS/resource functions where they satisfy requirements. MRSN owns a constrained service registry and stable naming conventions. V1 services are explicit PRIVATE_DIRECT records with ACL; no automatic port discovery. Use an owned domain subdomain and DNS-01 public certificates for HTTPS where needed; private-only names need not pretend to have publicly trusted certificates.

## 10. Outage behavior
NetBird CE peer/control behavior must be measured; do not assume commercial HA. MRSN retains last committed policy snapshot, blocks privilege escalation while control is unavailable and provides a tested backup/restore procedure. Egress and firewall fail-closed behavior remains local.

## 11. Deployment hypothesis
One HK candidate controller plus independent relay candidates in HK/US/MY is a hypothesis, not a fixed topology. Phase 0 must validate actual mainland reachability, TCP/UDP behavior, provider restrictions, controller availability and recovery before selecting locations.
