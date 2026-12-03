# MRSN Phase 0 — Network Feasibility and G0

## Status
Official documentation review is complete. Real-host tests have NOT RUN. G0 is PENDING, not passed.

## 1. Safety
Do not blanket-lock firewalls. Preserve existing SSH/RDP and provider console until replacement is verified. Do not test unauthorized destinations. Do not treat official docs as evidence of actual cross-region connectivity.

## 2. Host inventory
For each intended host record region/country, provider/ISP/ASN, OS/build, CPU/RAM, IPv4 static/dynamic, IPv6/prefix, LAN routes, NAT/CGNAT, outbound TCP/UDP, inbound firewall, bandwidth/transfer limits and out-of-band console availability. Never store passwords/private keys.

## 3. Region pairs
Test mainland-HK, mainland-US, mainland-MY, HK-US, HK-MY, US-MY and relevant reverse directions. Record carrier/ISP and access line. Test IPv4/IPv6 TCP, UDP, WireGuard direct, Relay over TCP 443 and UDP 443/QUIC, DNS, MTU, RTT/loss/jitter and authorized destination reachability.

## 4. Pinned substrate trial
Pin NetBird CE v0.84.1 for initial reproducible trial. Verify Community Edition deployment/licensing; API/CLI operations; setup-key lifecycle and external approval gate; group/policy/Networks/domain resource/routing peer operations; IPv6 overlay; TCP 443 WebSocket and UDP 443 QUIC relay; controller outage/recovery; Windows 11 sleep/resume/firewall; cloud DNS/address range collision; peer revocation.

Re-check security advisories before deployment; pin changes require an ADR.

## 5. Suggested measurement protocol (not results)
For cross-region UDP and TCP 443, test continuously for 72 hours including peak periods. Suggested initial thresholds: no outage longer than 5 minutes; peak packet loss <=5%; control TLS reconnect success >=99%; relay reconnect <=30 seconds. For each candidate egress, test approved destination DNS/TCP/TLS every five minutes over 24 hours with >=99% success. These are proposed gates requiring owner approval and measurement, not verified facts.

If direct UDP fails, test TCP 443 Relay. If TCP 443 also fails, use only a permitted provider/carrier path or mark region pair unsupported. Do not create an unapproved cross-border bypass.

## 6. IPv6 and DNS
Verify controller/relay IPv4 and IPv6 reachability; test IPv6-only peer to IPv4-only peer through dual-stack relay. Inspect VPC, Docker, Kubernetes and provider-reserved address ranges before choosing overlay CIDRs. Specifically check cloud DNS and 100.64.0.0/10 collisions. Verify IPv4/IPv6 fail-closed egress with packet capture.

## 7. Recovery
Each host must have tested out-of-band console or be marked NO-FIREWALL-LOCKDOWN. Test recovery login, independent timer rollback and emergency overlay path. Emergency path must not be modified by firewall migration.

## 8. Compliance and destination allowlist
Owner documents permitted cross-region transport/carrier and obtains appropriate legal/provider review. Each destination in egress allowlist must be checked against applicable law, provider policy and destination service terms. Routing must not be used to evade geographic eligibility restrictions.

## 9. Results template
| Test | Source/ISP | Destination/ISP | Family | Transport | Result | RTT p50/p95 | Loss | Reconnect | Notes |
|---|---|---|---|---|---|---|---|---|---|
| TBD | TBD | TBD | IPv4/IPv6 | UDP/TCP443 | NOT RUN | — | — | — | — |

## 10. G0 exit
Host inventory complete; region tests run or blocked; control reachability known; CE adapter capability verified; license reviewed; IPv6/DNS collisions understood; recovery proven per host; destination/transport compliance documented; topology selected from evidence.
