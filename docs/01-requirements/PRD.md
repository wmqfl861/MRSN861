# MRSN V1.0 — Product Requirements (Route A)

## 1. Status and selected route
Route A is selected: self-hosted NetBird Community Edition is the initial overlay substrate; MRSN builds a thin policy, safety, egress and audit layer. NetBird v0.84.1 is the pinned proof-of-concept baseline, subject to security/compatibility review. Official documentation review is complete; actual-host Phase 0 is pending.

## 2. Owner-confirmed environment
- Initial fleet: 10–30 servers.
- Regions currently deployed: mainland China, Hong Kong, Malaysia and United States. Future regions must be addable without code changes.
- Server OS: Windows 11 Pro, Ubuntu 24 LTS and Ubuntu 26 LTS.
- Administrator devices: Windows, Linux and mobile.
- All managed cloud servers have a provider console for out-of-band recovery. Console login and recovery procedure still need a safe canary test before firewall changes.
- Mainland China has the dynamic-IP server(s). Dynamic endpoint support remains generic and may be used by future devices elsewhere.
- Cloud provider is intentionally vendor-agnostic: do not depend on a specific vendor API, metadata service, firewall API, DNS API or proprietary agent. Use portable OS/network interfaces and documented NetBird interfaces. Provider-specific integrations are optional adapters only.
- IPv4 and IPv6; static/dynamic endpoints; private LAN/NAT/CGNAT.
- Mainland nodes can access some external destinations but not others.
- Hong Kong nodes may require an approved overseas egress for destinations unavailable directly.
- Each eligible node can select multiple relay candidates and egress candidates.
- Prefer a suitable fast path; allow manual pinning, primary/backup and exclusions.
- Destination-specific routing by domain/IP/CIDR; strict domain routing uses an explicit proxy where substrate routing is insufficient.
- Stable private device/service names and explicit service publishing required.

## 3. Route A responsibility boundary
NetBird Community Edition provides the initial encrypted overlay, peer connectivity, NAT traversal, relay, clients, core groups/policies, Networks/resources and supported routing primitives. MRSN must not fork NetBird for the first implementation.

MRSN owns:
- administrator-approved enrollment gate and device fingerprint confirmation;
- extensible region/device/group policy model and deterministic compiler;
- egress candidate authorization and selection;
- strict fail-closed domain proxy (limited V1 scope);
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
Use NetBird Community dashboard for substrate administration during V1. MRSN provides CLI/policy-as-code and a small read-only/approval view first. Admin access via Passkey/MFA where available. SSH uses short-lived SSH CA certificates if feasible; otherwise per-admin public keys. RDP uses native client over overlay. V1 audit is connection-level, not command/screen recording.

### FR-05 Relay/path
Use NetBird Relay and STUN implementation; verify UDP/QUIC and TCP/WebSocket on port 443. Relay transport and egress gateway remain separate. MRSN initially uses primary/backup, health checks and latency; no active bandwidth probing.

### FR-06 Multi-egress
Each source node can have multiple approved egress candidates. Modes: direct, fixed, automatic, policy. Region defaults for mainland/HK/overseas; region registry must support future regions. Rule precedence and conflict behavior are in ROUTING-AND-EGRESS.md. Strict fail-closed domain routing uses explicit CONNECT/SOCKS proxy bound only to overlay interfaces. IP-layer routing is CIDR-focused; OS-wide protocol/port steering is deferred.

### FR-07 IPv4/IPv6
Reuse substrate dual-stack overlay support, validate pinned version. Ensure host firewall and egress behavior cover both families. If egress cannot safely carry IPv6, default block IPv6 for that rule; never silently bypass selected egress.

### FR-08 Dynamic endpoints/NAT
Use substrate endpoint discovery and NAT traversal. Current known dynamic-IP devices are in mainland China. Public IP changes do not change device identity. CGNAT/private nodes require a permitted outbound control/relay path; direct P2P is not guaranteed.

### FR-09 Private DNS/services
Reuse substrate DNS/resource capabilities where appropriate. MRSN adds explicit service registry and naming/ACL conventions. V1 service publication is PRIVATE_DIRECT only; reverse-proxy gateway and public publishing are deferred. DNS is discovery, not authorization.

### FR-10 Safe operations
MRSN signs policy release artifacts; validates and stages firewall changes; uses independent OS timer/Task Scheduler rollback; preserves emergency management path; audits actions. Do not modify substrate internal state or host firewall globally.

## 5. Non-functional requirements
- Lightweight MRSN thin layer; no mandatory Kubernetes/Redis/Kafka.
- Go for MRSN CLI/adapter unless later evidence says otherwise.
- Provider-agnostic: no mandatory cloud-vendor SDK or control-plane API.
- No custom cryptography or custom overlay protocol.
- Controller is not in the data path.
- Explain route decisions.
- Stable, versioned adapter interface.
- Security and recoverability override convenience.
- Performance targets remain provisional until actual-host measurement.

## 6. V1 exclusions
No NetBird fork; no custom WireGuard client/data plane; no custom NAT traversal/Relay; no custom dashboard replacement; no unrestricted public proxy; no TLS MITM; no unlimited multi-hop egress; no active bandwidth probing; no OS kernel driver; no Agent self-update; no command/screen recording; no commercial NetBird-only features assumed.

## 7. Acceptance
- Pinned NetBird CE version installs in test environment on Windows 11 Pro and Ubuntu 24/26 LTS.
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
- No dependency on Enterprise-only features or a specific cloud vendor.

## 8. Owner decisions still required
Destination/domain allowlist and fail-closed classification; whether admin phones can install overlay client; exact controller/relay placement; whether native mobile app is needed. Cloud provider brand is not a requirement. The owner reports provider consoles exist; safe recovery test remains a G0 task.
