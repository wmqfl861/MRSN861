# MRSN V1.0 — Routing, Relay and Multi-Egress

## 1. Definitions
- Peer: device on private overlay.
- Relay: forwards encrypted overlay packets when direct connectivity is unavailable.
- Egress Gateway: forwards explicitly authorized traffic from an overlay source to the public Internet.
- Routing Peer: provides access to approved private subnets.
- Egress policy: decision for a source and destination to use direct Internet or an approved gateway.

Relay and Egress are separate roles, even if one host runs both.

## 2. Per-device modes
- DIRECT: use local Internet path for unmatched destinations.
- FIXED: use a designated approved egress.
- AUTOMATIC: select among approved candidates using measured quality.
- POLICY: select by destination/domain/IP/protocol/port/service.

Each device may have multiple candidates, primary/backup order, enable/disable and exclusion controls. Online status alone does not authorize a gateway.

## 3. Region policy
Top-level regions:
- MAINLAND_CHINA
- HONG_KONG
- OVERSEAS

Region is assigned by an administrator, not silently inferred from geolocation. Country/city/provider are metadata. Each region defines direct behavior, egress candidates, primary/backup, destination rules, DNS behavior, failure mode and allowed cross-region paths.

## 4. Rule precedence
1. Security deny and emergency isolation.
2. Explicit destination/service rule.
3. Device-specific rule.
4. Region policy.
5. Global default.

Conflicting rules at equal precedence are invalid. Authorization is checked before route selection. A route action cannot override a deny.

## 5. Matchers and limitations
V1 matchers: exact FQDN, defined suffix/wildcard semantics, IPv4/IPv6 address, CIDR, TCP/UDP, destination port and registered service identity.

Handle DNS TTL, CNAME, CDN shared IP, DoH/DoT bypass, application-managed DNS, QUIC/UDP and IPv6. An IP shared by unrelated CDN hostnames cannot reliably identify one hostname. Do not route all traffic to that shared IP through one site's egress without explicit acknowledgement. For strict hostname routing, use managed CONNECT/SOCKS or application integration. No TLS MITM in V1.

## 6. Candidate filtering and scoring
Hard filters: approved, online, Egress role enabled, source authorized, destination reachable, region constraints satisfied, no route loop, adequate capacity and permitted failure mode.

Score by RTT, loss, jitter, throughput, gateway load, destination success and historical stability. Interactive traffic prioritizes latency/jitter; bulk transfer prioritizes throughput/loss; service access prioritizes destination success. Expose a human-readable route explanation.

## 7. Stability and failover
Use sample thresholds, consecutive failures, hysteresis, hold-down and backup pre-check. Prefer new flows on a new gateway; existing flows may break if connection state cannot migrate. Record decision, measurements, policy version and reason. Sensitive destinations default to fail-closed. Fail-open direct fallback requires explicit approval and audit.

## 8. Loop prevention
V1 Internet egress defaults to one logical egress hop: source -> approved egress -> Internet. Relay may carry the encrypted peer path underneath but does not add a logical egress hop. Reject A->B->A cycles, self-egress loops, gateway default route into its own overlay, conflicting subnet routes and unintended transit. Arbitrary multi-hop egress is out of scope.

## 9. Regional examples
Mainland node: domestic destinations direct; selected reachable external destinations use approved HK/overseas gateway. Hong Kong node: local reachable destinations direct; selected unavailable destinations use approved overseas gateway. Overseas node: local direct by default; selected destinations may use another approved region. These are policy examples, not claims of destination availability or legal permission.

## 10. Simulation before apply
Resolve source/destination, evaluate deny, resolve precedence, verify gateway role/authorization, check path and destination reachability, inspect DNS and both IP families, detect loops/conflicts, estimate quality, show expected egress region/address and failover behavior. High-impact changes require explicit approval.
