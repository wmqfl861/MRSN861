# MRSN Phase 0 — Network Feasibility and G0

## Status
Official documentation review is complete. Real-host tests have NOT RUN. G0 is PENDING, not passed.

## 1. Confirmed environment
- Regions: mainland China, Hong Kong, Malaysia and United States; future regions must be addable.
- OS: Windows 11 Pro, Ubuntu 24 LTS, Ubuntu 26 LTS.
- Dynamic IP: currently known on mainland China server(s).
- Provider console: owner confirms cloud servers have a console.
- Provider: small/varied providers; MRSN must be vendor-agnostic and must not require provider APIs.
- Server count: initially 10–30.

## 2. Safety
Do not blanket-lock firewalls. Preserve current SSH/RDP until replacement is verified. Test the provider console recovery procedure on each canary; console availability alone is not proof that credentials and recovery work. Do not test unauthorized destinations.

## 3. Host inventory
Record only operational properties: stable host label, region, OS/build, CPU/RAM, IPv4/IPv6, static/dynamic, NAT/CGNAT, outbound TCP/UDP, inbound firewall, bandwidth/transfer limits, and console recovery tested yes/no. Provider brand is optional metadata and must not drive product architecture. Never store passwords/private keys.

## 4. Region pairs
Test mainland-HK, mainland-US, mainland-MY, HK-US, HK-MY, US-MY and relevant reverse directions. Test IPv4/IPv6 TCP, UDP, direct WireGuard, Relay TCP 443 WebSocket and UDP 443 QUIC, DNS, MTU, RTT/loss/jitter and authorized destination reachability.

## 5. Pinned substrate trial
Pin NetBird CE v0.84.1 for initial reproducible trial. Verify Community API/CLI operations, setup-key lifecycle and external approval gate, groups/policies/Networks/domain resources/routing peers, IPv6 overlay, TCP/UDP 443 relay, controller outage/recovery, Windows 11 Pro sleep/resume/firewall, dynamic mainland endpoint change, peer revocation, and DNS/address range collisions.

Re-check security advisories before deployment; pin changes require an ADR.

## 6. Measurement protocol (proposed, not results)
For cross-region UDP/TCP 443, run continuously for 72 hours including peak periods. Proposed thresholds for owner review: no outage >5 minutes; peak loss <=5%; control TLS reconnect success >=99%; relay reconnect <=30 seconds. For each approved destination egress, test DNS/TCP/TLS every five minutes over 24 hours with >=99% success. These are proposed acceptance gates, not verified facts.

If direct UDP fails, test TCP 443 Relay. If TCP 443 also fails, mark the path unsupported unless an authorized reachable alternative exists. No provider-specific API is assumed.

## 7. IPv6 and DNS
Verify controller/relay v4/v6 reachability; IPv6-only to IPv4-only through dual-stack relay; check LAN/VPC/Docker/reserved ranges and 100.64.0.0/10 collisions. Verify IPv4/IPv6 fail-closed egress with packet capture.

## 8. Recovery
For each canary, log into provider console, prove recovery access, and test the independent rollback mechanism. Do not change public management firewall until this succeeds. Emergency path must not be modified by the firewall migration.

## 9. Compliance and destination allowlist
Core MRSN design remains provider-agnostic. Cross-region transport and destination routing must be configurable rather than hard-coded. Deployment and use still remain subject to applicable laws, provider terms and destination service terms; the software will not attempt to bypass access controls or geographic eligibility restrictions. Owner is responsible for selecting permitted networks and destinations.

## 10. Results template
| Test | Source region/OS | Destination region/OS | Family | Transport | Result | RTT p50/p95 | Loss | Reconnect | Notes |
|---|---|---|---|---|---|---|---|---|---|
| TBD | TBD | TBD | IPv4/IPv6 | UDP/TCP443 | NOT RUN | — | — | — | — |

## 11. G0 exit
Host inventory complete; region tests run/blocked; control reachability known; CE capability verified; licensing reviewed; IPv6/DNS collisions understood; console recovery tested per canary; topology selected from measured evidence.
