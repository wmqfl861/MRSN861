# MRSN Phase 0 — Network Feasibility Test Plan

## 1. Purpose and status
Determine whether actual servers/providers support control connectivity, direct peer paths, relay fallback, IPv4/IPv6, dynamic endpoints, NAT/CGNAT and egress. This is a plan; no test results are claimed yet.

## 2. Safety
Do not apply blanket firewall lockdown during feasibility tests. Preserve existing SSH/RDP and provider-console recovery until replacement is verified. Use test ports and temporary peer configs. Test only authorized destinations. Redact credentials and keys.

## 3. Host inventory
For each host record a non-secret label, region/country, provider/ISP/ASN if known, OS/build, CPU/RAM, public IPv4 static/dynamic, public IPv6/prefix, LAN addresses, NAT/CGNAT indicators, outbound protocols, inbound rules, bandwidth/transfer limits and recovery console availability. Never put passwords or private keys in inventory.

## 4. Region-pair matrix
Test:
- Mainland ↔ Hong Kong
- Mainland ↔ US
- Mainland ↔ Malaysia
- Hong Kong ↔ US
- Hong Kong ↔ Malaysia
- US ↔ Malaysia

For each pair test IPv4 TCP/UDP, IPv6 TCP/UDP where available, direct WireGuard feasibility, NAT traversal, relay fallback, RTT/jitter/loss/throughput, MTU/fragmentation and destination reachability from each egress.

A failed ping alone does not prove transport failure; test the actual protocol/port.

## 5. Dynamic/NAT matrix
Test static public IPv4, dynamic IPv4 change, dynamic IPv6/prefix change, IPv4 NAT, restrictive/symmetric NAT where identifiable, CGNAT, dual NAT and private-only hosts with outbound access. Confirm authenticated endpoint update and stable device UUID/overlay address.

## 6. Platform matrix
Windows 11 ↔ Windows 11; Windows 11 ↔ Ubuntu 24.04; Windows 11 ↔ Ubuntu 26.04; Ubuntu 24.04 ↔ Ubuntu 26.04; Ubuntu ↔ Ubuntu; mobile browser management. Record service lifecycle, driver/kernel compatibility, firewall/routes, suspend/resume and reboot recovery.

## 7. Metrics
Record median/p95 RTT, jitter, loss, sustained throughput, CPU/memory, connection establishment time, recovery after IP change, relay overhead, MTU and concurrent connection capacity. Separate baseline public path from overlay overhead.

## 8. Resilience
Test controller outage during existing and new peer sessions, relay outage, egress outage, DNS outage, Agent restart, host reboot, stale endpoint, invalid signed config and firewall apply failure. Verify cached policy does not grant privilege.

## 9. Egress destination checks
For each approved destination and candidate egress test DNS, TCP/UDP, TLS handshake, application health where authorized, public egress IP, ACL and IPv4/IPv6 leaks. Do not assume destination availability by geography.

## 10. Results template
| Test ID | Source | Destination | Family | Protocol | Result | RTT p50/p95 | Loss | Throughput | Notes |
|---|---|---|---|---|---|---|---|---|---|
| TBD | TBD | TBD | IPv4/IPv6 | TCP/UDP | NOT RUN | — | — | — | — |

Statuses: NOT RUN, PASS, FAIL, BLOCKED, NEEDS REVIEW.

## 11. Exit criteria
All hosts inventoried; required region tests run or marked blocked; control reachability known; direct/relay behavior documented; IPv6/firewall parity understood; dynamic update demonstrated; recovery documented; egress reachability measured; topology selected from evidence.
