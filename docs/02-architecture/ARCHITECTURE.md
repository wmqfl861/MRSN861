# MRSN V1.0 — System Architecture

## 1. Architecture
Use a centralized control plane and distributed data plane. The controller manages identity, authorization, configuration and coordination. Agents enforce signed policy locally. Ordinary peer traffic must not hairpin through the controller.

Components:
- Responsive Admin UI and REST API
- Go modular-monolith controller
- Identity/certificate authority functions
- Policy compiler and configuration signer
- PostgreSQL metadata store
- Cross-platform server Agent
- WireGuard data plane
- Endpoint discovery and NAT traversal
- Regional Relay service
- Egress Gateway service
- Private DNS and Service Registry

## 2. Trust boundaries
**Administrator to controller:** HTTPS, WebAuthn/passkey, MFA, CSRF protection, session expiry and audit.

**Agent to controller:** per-device mTLS. Enrollment is separate from routine authentication. Configuration is signed and versioned.

**Peer to peer:** WireGuard peer identity; never trust source IP as device identity.

**Agent to Relay:** authenticated allocation; relay forwards opaque encrypted packets and has no peer private keys.

**Source to Egress:** separate egress authorization. Enforce source identity, destination, protocol, port, region, rate and volume limits.

**Client to Service:** discovery is not authorization. Destination Agent or service gateway validates ACL.

## 3. Control plane
Responsibilities: admin sessions, enrollment, device approval/revocation, certificate lifecycle, overlay allocation, peer/relay coordination, access policies, egress and route policies, private DNS/service registry, telemetry, signed config and audit.

On controller outage, Agents retain last valid signed configuration and existing approved tunnel state. New enrollment, privilege elevation and sensitive policy changes fail closed. Expiry semantics must be explicit.

## 4. Data plane
WireGuard provides encrypted overlay. Linux kernel implementation is preferred where supported. Windows implementation must be validated on Windows 11.

Peer connectivity gathers IPv4/IPv6 candidates, attempts direct paths and re-discovers after interface/address changes. NAT traversal is not guaranteed for symmetric/restrictive NAT.

Relay is a regional fallback, transports opaque encrypted packets, and has bandwidth/session quotas. Relay role is independent from egress role.

Egress Gateway forwards only authorized overlay traffic to the Internet. It applies source-specific ACL, anti-spoofing, destination/port policy, rate limits and audit. It must not become an open proxy.

## 5. Agent modules
1. Identity and credential manager
2. Control-plane client
3. Interface/endpoint discovery
4. WireGuard manager
5. Peer/path manager
6. Relay client
7. Optional Egress Gateway
8. Routing policy executor
9. DNS policy client
10. Explicit service registration/proxy
11. Firewall manager
12. Health/telemetry
13. Configuration transaction and rollback
14. Signed update manager
15. Local audit logger

Use one authoritative configuration manager; modules must not independently mutate routes/firewall.

## 6. Controller deployment
Start with Go modular monolith, PostgreSQL, TLS reverse proxy and background workers in the same deployment. Relay and egress processes are independently deployable. Avoid Kubernetes, Redis and Kafka for 10–30 initial nodes unless measurements justify them.

Hong Kong is a candidate controller location, not a fixed assumption. Validate mainland reachability, provider reliability, recovery and redundancy. Avoid a single host being the only controller, relay, egress and recovery path.

## 7. Management access
Responsive web console first, usable from Windows, Linux and mobile browsers. SSH uses per-admin/device keys or short-lived certificates. RDP is private-overlay-only. Management gateway must not be an unrestricted TCP proxy or store plaintext fleet credentials.

## 8. IPv4/IPv6 and dynamic endpoint
Device UUID and overlay address are stable. Public IPv4/IPv6 endpoints are mutable locators with scope, interface, freshness and reachability metadata. Authenticated endpoint changes update candidates but never change identity or grant access. Apply IPv6 firewall parity and leak prevention.

## 9. Private DNS and services
Private DNS maps stable names to overlay identities/service gateway, not ephemeral public IP. Services are explicitly registered with protocol, port, health and ACL. DNS is discovery only. Public publishing is not a default V1 feature.

## 10. Failure behavior
- Controller outage: retain valid cached policy; prohibit privilege escalation.
- Relay outage: try another approved relay; retain direct paths.
- Egress outage: obey explicit fail-closed or approved fail-open.
- Dynamic endpoint change: stale old locator, discover new one and reconnect.
- DNS stale record: expire safely; never resolve to an untrusted public endpoint.
- Firewall apply failure: rollback and report.
- Management path risk: require out-of-band recovery before commit.

## 11. Proposed technology
Go, WireGuard, established ICE/STUN-style mechanisms, Relay, PostgreSQL, React/TypeScript, gRPC/Protobuf, HTTPS REST, nftables, Windows Defender Firewall and potentially WFP. Final component choice is subject to Phase 0 compatibility, licensing and security review.
