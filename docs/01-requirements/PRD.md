# MRSN V1.0 — Product Requirements (Route A)

## 1. Status and selected route
Route A is selected: self-hosted NetBird Community Edition is the initial overlay substrate; MRSN builds a thin policy, safety, egress and audit layer. The first proof-of-concept baseline is NetBird v0.84.1, pinned for repeatability, not a commitment to deploy that version without compatibility/security review. Official documentation review is complete; actual-host Phase 0 is not passed.

## 2. Confirmed environment
- Initially 10–30 servers.
- Windows 11, Ubuntu 24.04 and Ubuntu 26.04.
- Admin clients: Windows, Linux and mobile.
- Regions: MAINLAND_CHINA, HONG_KONG, OVERSEAS.
- IPv4 and IPv6; static/dynamic endpoints; private LAN/NAT/CGNAT.
- Mainland nodes can reach some external destinations but not others.
- Hong Kong nodes may require approved overseas egress for destinations unavailable directly.
- Each eligible node can select multiple relay candidates and egress candidates.
- Fast suitable path preferred; manual pinning, primary/backup and exclusions required.
- Destination-specific routing by domain/IP/CIDR; strict domain routing uses explicit proxy where substrate routing is insufficient.
- Stable private device/service names and explicit service publishing required.

## 3. Route A responsibility boundary
NetBird Community Edition provides the initial encrypted overlay, peer connectivity, NAT traversal, relay, clients, core groups/policies, Networks/resources and supported routing primitives. MRSN must not fork NetBird for the first implementation.

MRSN owns:
- administrator-approved enrollment gate and device fingerprint confirmation;
- region/device/group policy model and deterministic compiler;
- egress candidate authorization and selection;
- strict fail-closed domain proxy (initially limited scope);
- host firewall migration/rollback and emergency access procedure;
- audit aggregation and operational runbooks;
- private service registry conventions and additional validation.

All integration must use supported NetBird APIs/CLI/configuration. No direct writes to NetBird internal database.

## 4. Functional requirements

### FR-01 Enrollment
NetBird setup keys/registration are not treated as MRSN approval by themselves. MRSN issues short-lived enrollment authorization, displays device public-key fingerprint, requires owner approval, then provisions the substrate using supported interfaces. Revocation removes MRSN authorization and triggers substrate peer/policy revocation. Do not rely on commercial Peer Approval.

### FR-02 Encrypted overlay
Reuse NetBird WireGuard-based peer connectivity, endpoint negotiation and relay. Prefer direct paths. Validate TCP 443 relay fallback in actual networks. No custom VPN protocol.

### FR-03 Access control
Default deny. Use NetBird groups/policies/Networks where supported. MRSN compiler validates intended policy before publishing. Device/service discovery never grants access. MRSN approval gate is separate from substrate group membership.

### FR-04 Management
Use NetBird Community dashboard for substrate administration during V1. MRSN provides CLI/policy-as-code and a small read-only/approval view first. Admin access via Passkey/MFA where available in chosen identity setup. SSH uses short-lived SSH CA certificates if operationally feasible; otherwise per-admin public keys. RDP uses native client over overlay. V1 audit is connection-level, not command recording or screen recording.

### FR-05 Relay/path
Use NetBird Relay and STUN implementation; verify UDP/QUIC and TCP/WebSocket on port 443. Relay transport and egress gateway remain separate. MRSN initially uses primary/backup, health checks and latency; no active bandwidth probing.

### FR-06 Multi-egress
Each source node can have multiple approved egress candidates. Modes: direct, fixed, automatic, policy. Region defaults for mainland/HK/overseas. Rule precedence and conflict behavior are defined in ROUTING-AND-EGRESS.md. Strict fail-closed domain routing uses an explicit CONNECT/SOCKS proxy bound only to overlay interfaces. IP-layer routing is CIDR-focused; OS-specific protocol/port steering is deferred.

### FR-07 IPv4/IPv6
Reuse substrate dual-stack overlay support, validate selected pinned client/server version. Ensure host firewall and egress behavior cover both families. If egress cannot safely carry IPv6, default block IPv6 for that rule; never silently bypass the selected egress.

### FR-08 Dynamic endpoints/NAT
Use substrate endpoint discovery and NAT traversal. Public IP changes do not change device identity. CGNAT/private nodes require a permitted outbound control/relay path; direct P2P is not guaranteed.

### FR-09 Private DNS/services
Reuse substrate DNS/resource capabilities where appropriate. MRSN adds explicit service registry and naming/ACL conventions. V1 service publication is PRIVATE_DIRECT only; reverse-proxy gateway and public publishing are deferred. DNS is discovery, not authorization.

### FR-10 Safe operations
MRSN signs its own policy release artifacts; validates and stages firewall changes; uses an independent OS timer/Task Scheduler rollback; preserves emergency management tunnel; audits actions. Do not modify substrate internal state or host firewall globally.

## 5. Non-functional requirements
- Lightweight MRSN thin layer; no mandatory Kubernetes/Redis/Kafka.
- Go for MRSN CLI/agent/adapter unless later evidence says otherwise.
- No custom cryptography or custom overlay protocol.
- Controller is not in the data path.
- Explain route decisions.
- Stable, versioned adapter interface.
- Security and recoverability override convenience.
- Performance targets remain provisional until actual-host measurement.

## 6. V1 exclusions
No NetBird fork; no custom WireGuard client/data plane; no custom NAT traversal/Relay; no custom dashboard replacement; no unrestricted public proxy; no TLS MITM; no unlimited multi-hop egress; no active bandwidth probing; no OS kernel driver; no Agent self-update; no command recording/screen recording; no commercial NetBird-only features assumed.

## 7. Acceptance
- Pinned NetBird CE version installs in test environment on selected server/client OS.
- MRSN enrollment approval precedes granting MRSN groups/egress.
- Revocation removes new access within agreed measured threshold.
- Default-deny policies validated with negative tests.
- IPv4/IPv6 behavior tested; no leak for fail-closed routes.
- Relay fallback works over TCP 443 in tested restrictive paths.
- Multi-egress candidates require explicit approval.
- Policy precedence test vectors pass and conflicting rules fail closed.
- Strict domain proxy cannot reach arbitrary destinations/ports.
- Dynamic endpoint changes preserve device identity and private names.
- SSH/RDP migration has external scan and timed rollback evidence.
- Controller outage and recovery behavior documented.
- No dependency on Enterprise-only features in CE deployment.

## 8. Owner decisions still required
Cross-border network carrier/route and legal assessment; whether admin phones can install overlay client; destination/domain allowlist and fail-closed classification; per-host out-of-band console availability; Windows 11 edition/domain status; mobile-native vs browser; final controller/relay locations. Until confirmed, affected deployment tasks remain blocked or limited to lab work.
