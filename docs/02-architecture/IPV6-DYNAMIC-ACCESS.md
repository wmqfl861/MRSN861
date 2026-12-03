# MRSN V1.0 — IPv4/IPv6, Dynamic Endpoints and Private Services

## 1. Goal
A device remains the same MRSN device when public IPv4 or IPv6 changes. Dynamic addressing changes a locator, not identity.

Support IPv4-only, IPv6-only, dual-stack, static/dynamic addresses, changing IPv6 prefixes, private LAN, NAT and CGNAT. Prefer direct paths when feasible; use relay when needed.

## 2. Stable identity vs mutable locator
Stable: device UUID, device public identity key/certificate, overlay addresses, approved roles and ACLs.

Mutable: public IPv4, public IPv6/prefix, local interface addresses, UDP mapping/port, reachability, ISP and route metadata.

Never use public IP as primary key or proof of identity.

## 3. Endpoint model
Track address family, address, port, transport, interface, scope (public/private/link-local/ULA), observation source, last-seen, expiry, reachability and endpoint version.

IPv6 considerations:
- Track global unicast and prefix changes.
- Link-local addresses are not general remote endpoints.
- Use ULA for private overlay addressing where appropriate.
- Apply inbound firewall to global IPv6; absence of NAT is not security.
- Account for privacy/temporary address rotation.
- Validate path MTU and ICMPv6 behavior.
- Publish AAAA/private IPv6 records only where path and policy are valid.

Use non-overlapping overlay ranges and detect collisions with existing LAN routes.

## 4. Authenticated endpoint update flow
1. Agent loads stable identity.
2. Establishes authenticated outbound control session.
3. Discovers local IPv4/IPv6 candidates.
4. Controller-observed source endpoint may supplement local discovery.
5. Agent reports candidates with authenticated identity and monotonic version.
6. Controller checks freshness, device status and replay.
7. Candidate set is updated; old endpoints become stale/history.
8. Peer manager tests direct paths.
9. Approved relay is used if direct fails.
10. Repeat after address/interface/network change without re-enrollment.

Rate-limit changes and reject stale/replayed updates.

## 5. NAT and CGNAT
Outbound control connectivity allows enrollment without inbound public reachability. Use reviewed NAT traversal methods where practical. Direct P2P cannot be guaranteed for symmetric/restrictive NAT or provider filtering. CGNAT/private-only devices require a permitted outbound path to controller or relay. If no path exists, software cannot create reachability.

Relay sessions are authenticated, quota-limited and opaque to the relay. Relay does not terminate the WireGuard security boundary.

## 6. Private DNS
Use a private namespace selected before implementation, such as mrsn.internal. Device/service examples:
- server-a.mrsn.internal
- server-d.mrsn.internal
- api.server-d.mrsn.internal
- ssh.server-d.mrsn.internal

Resolve to stable overlay identity or service gateway, not transient public IP. Use authenticated DNS transport and versioned records. DNS is discovery only; ACL is checked on connection.

## 7. Service registry
Explicit registration only; never publish every listening port. Record service UUID, owner device, name/FQDN, protocol, local bind/port, access mode, health, allowed sources and policy version.

V1 access modes:
- PRIVATE_DIRECT: connect over overlay to registered service.
- PRIVATE_GATEWAY: use authenticated service gateway/reverse proxy.

Public Internet publishing is deferred. Future public publishing needs a separate threat model, exposure approval, TLS, rate limiting and abuse controls.

## 8. Service types
Target TCP, UDP where validated, HTTP/HTTPS reverse proxy for registered services, SSH and private RDP. Proxy must not allow arbitrary destinations or ports.

## 9. DNS limitations
Shared CDN IPs, application-managed DNS and DoH/DoT can make hostname routing ambiguous. Document controlled-DNS assumptions; warn where matching is uncertain; support managed proxy mode for strict hostname routing. No TLS interception.

## 10. Recovery
On offline: mark endpoints stale, retain identity/service registrations, stop using stale public endpoint and preserve policy. On return: authenticate same identity, report new endpoints, validate paths, restore health/DNS and re-check ACL.

## 11. Acceptance tests
IPv4-only, IPv6-only and dual-stack enrollment; dynamic v4/v6 change; identity/name stability; CGNAT outbound relay; restrictive NAT fallback; stale update rejection; service explicit registration; ACL enforcement; IPv6 firewall parity.
