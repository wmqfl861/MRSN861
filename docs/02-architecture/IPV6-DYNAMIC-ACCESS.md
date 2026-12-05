# MRSN V1.0 — IPv4/IPv6 and Dynamic Access on Route A

## 1. Substrate responsibilities
NetBird client/management provides dual-stack overlay, endpoint discovery and NAT traversal. MRSN does not implement a new tunnel or DDNS protocol. Pin the client/server version and validate v4/v6 behavior in Phase 0.

## 2. Identity and locator
Stable device UUID and device credentials identify a peer. Public IPv4, IPv6 address/prefix, local interface, NAT mapping and reachability are mutable endpoint metadata. An endpoint update never changes identity or grants access.

## 3. Dynamic IP and CGNAT
Use substrate outbound registration and peer discovery. Attempt direct paths where feasible; use relay when required. A CGNAT/private node needs a permitted outbound path to controller/relay. Direct P2P is not guaranteed. Do not expose a private service publicly to compensate for a failed path.

## 4. IPv6 policy
- Enable substrate IPv6 overlay only after version and group compatibility checks.
- Apply host firewall controls to global IPv6 as well as IPv4.
- Every egress policy declares IPv6 behavior.
- Default block IPv6 for a destination if approved gateway cannot carry it.
- Validate DNS A/AAAA behavior and absence of direct IPv6 leaks.
- Detect collisions between overlay ranges and LAN/VPC/Docker networks.
- Do not assume link-local IPv6 is remotely reachable.

## 5. Private DNS
Prefer supported substrate DNS/resources for peer and domain discovery. MRSN service names resolve to stable overlay identity or service resource, not public dynamic IP. DNS is discovery only; ACL is checked independently. Select an owned domain subdomain for publicly trusted HTTPS certificates; do not rely on a public CA issuing certificates for .internal.

## 6. Service registry
V1 explicitly registers services with owner device, name, protocol, port, health and ACL. Initial access mode is PRIVATE_DIRECT. Do not auto-publish listening ports. Defer private gateway reverse proxy and public publishing until separately reviewed.

## 7. Acceptance
Test IPv4-only, IPv6-only and dual-stack nodes; dynamic endpoint change; CGNAT relay fallback; stable identity and service name; IPv6 firewall parity; fail-closed IPv6 leak test; unregistered service denied; ACL enforced regardless of DNS result.
