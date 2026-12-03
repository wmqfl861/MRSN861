# MRSN V1.0 — Product Requirements Document

## 1. Purpose and status
MRSN (Multi-Region Secure Network) is a planned self-hosted zero-trust private network and intelligent service-access platform for 10–30 initial servers distributed across mainland China, Hong Kong, the United States, Malaysia and other regions. This repository currently records requirements and design only. No production implementation or network test is claimed.

## 2. Confirmed user environment
- Servers: initially 10–30.
- Server OS: Windows 11, Ubuntu 24.04 and Ubuntu 26.04.
- Administrator clients: Windows, Linux and mobile (Android/iOS).
- Regions: mainland China, Hong Kong and overseas; country/city/provider are additional metadata.
- Independent public IPv4 addresses exist, but some may be dynamic. IPv6 is required.
- Mainland servers can access some external destinations but not others.
- Hong Kong servers may need an approved overseas egress for specific unavailable services, including AI services.
- Each eligible server can have one or more relay candidates and one or more Internet-egress candidates.
- Prefer the fastest suitable path; allow manual pinning, primary/backup and exclusions.
- Allow per-website/domain/IP/protocol/port routing to a selected egress.
- Provide independent defaults for mainland China, Hong Kong and overseas.
- Dynamic-IP, private-LAN and CGNAT devices should join without manual reconfiguration after address changes and expose approved services under stable private names.

## 3. Product outcomes
1. Stable cryptographic device identity independent of public IP.
2. Encrypted server-to-server overlay.
3. Public SSH, RDP, database and management ports closed by default.
4. One authenticated management console for inventory, policy, remote access and audit.
5. Direct peer path preferred; encrypted relay is fallback.
6. Per-device multi-egress and automatic path selection.
7. Region, device and destination-specific routing.
8. IPv4/IPv6, dynamic endpoints, NAT/CGNAT and private DNS.
9. Explicit private service publishing with per-service ACL.
10. Safe configuration rollout, rollback and emergency recovery.

## 4. Functional requirements

### FR-01 Enrollment and identity
Support Windows 11, Ubuntu 24.04 and Ubuntu 26.04. Use short-lived one-time enrollment tokens and administrator approval. Generate device private keys locally. Assign stable UUID and overlay address. Support certificate renewal and revocation. Public IP changes must not change identity.

### FR-02 Encrypted overlay
Use WireGuard-compatible implementations. Prefer direct peer connectivity; use authenticated relay fallback. Discover IPv4 and IPv6 endpoints. Avoid unnecessary tunnel recreation. Existing approved data-plane connections should continue during temporary controller outages where safe.

### FR-03 Zero-trust access
Default deny. Authorize source device/group to destination device/service/protocol/port. Support one-way initiation, temporary grants and revocation. Enforce policy locally. DNS resolution never grants access.

### FR-04 Management
Responsive web console for Windows, Linux and mobile browsers. Passkey/WebAuthn and MFA. Inventory, region, roles, online/path/security status. Audited SSH/RDP access. No shared fleet password or unrestricted TCP proxy.

### FR-05 Relay and path selection
Relay and Internet egress are separate roles. Support multiple regional relays. Measure RTT, loss, jitter, throughput, node load, availability and destination reachability. Automatic selection, manual pinning, primary/backup and exclusions. Use hysteresis and hold-down to prevent flapping.

### FR-06 Multi-egress routing
Each source node can select multiple approved egress candidates. Modes: direct, fixed, automatic and policy-based. Support three region defaults: MAINLAND_CHINA, HONG_KONG and OVERSEAS. Support device and destination overrides. Match exact domains, subdomains/wildcards, IP/CIDR, protocol and port. Security deny rules override routing. Conflicting rules at equal precedence must fail validation. Fail-closed is default for sensitive destinations; fail-open requires explicit approval. Never silently bypass policy.

### FR-07 IPv4 and IPv6
Support IPv4-only, IPv6-only and dual-stack nodes. Track public/private addresses, IPv6 addresses/prefixes, interface and reachability. Stable overlay addressing is independent of public endpoint. Apply equivalent firewall and leak prevention to both families. Support ULA for private overlay addressing where appropriate.

### FR-08 Dynamic endpoints and NAT
Detect and authenticate endpoint changes. Maintain endpoint history and freshness. Support NAT discovery and hole-punch attempts where feasible. Private-LAN and CGNAT nodes can connect outbound to controller/relay. Direct P2P is best-effort; restrictive NAT may require relay.

### FR-09 Private DNS and service publishing
Provide stable private device/service names. Explicitly register services; never publish every listening port automatically. Support TCP/UDP and private HTTP(S) gateway modes. Apply service ACL independent of DNS. Public service publishing is deferred. Domain routing must account for DNS TTL, CNAME, CDN shared IPs and encrypted DNS limitations.

### FR-10 Safe operations
Stage, validate and transactionally apply firewall/route changes. Keep known-good configuration and rollback. Require out-of-band recovery before hardening production firewall. Sign Agent updates. Audit enrollment, revocation, policy changes and route decisions.

## 5. Non-functional requirements
- Lightweight Agent; avoid heavy orchestration for the initial fleet.
- Go is preferred for controller and Agent, subject to validation.
- Linux kernel WireGuard preferred; Windows uses supported native implementation.
- Controller is not in the normal data path.
- Relay cannot decrypt end-to-end tunnel payload.
- Versioned APIs and Protobuf schemas.
- Explain why each route was selected.
- Security and recovery take precedence over convenience.
- Performance targets are provisional until measured.

## 6. Out of scope for V1
Custom VPN/cryptography, unrestricted public proxy, HTTPS MITM, unlimited multi-hop egress, full SIEM/SOC, AI autonomous remediation, Kubernetes requirement, SaaS billing and large distributed control plane.

## 7. Acceptance criteria
- Supported OS agents enroll and revoke.
- Device identity remains stable across public endpoint changes.
- IPv4-only, IPv6-only and dual-stack cases are tested.
- Direct path is preferred when verified; relay fallback works when required.
- Relay cannot decrypt application payload.
- Default-deny device/service ACLs are enforced.
- SSH/RDP are not publicly exposed after safe migration.
- Region/device/destination rules have deterministic precedence.
- Multiple egress candidates are measured and selectable.
- Dynamic/CGNAT nodes work through approved relay when outbound reachability exists.
- Private names survive endpoint changes.
- Unregistered services remain inaccessible.
- IPv4/IPv6 leak tests pass for fail-closed policies.
- Invalid network changes roll back without losing verified management access.
- Controller outage does not grant privileges.
- Audit explains enrollment, policy, route and revocation events.

## 8. Assumptions and open questions
A CGNAT node needs a permitted outbound path to a controller or relay; software cannot create reachability without a network path. Mainland-to-overseas reachability varies by provider, protocol and destination. Hong Kong is only a candidate controller location pending tests. Private DNS is required; public DNS integration is undecided. Mobile native app versus responsive web is undecided. Cross-border deployment and use must comply with applicable law, provider rules and destination terms.
