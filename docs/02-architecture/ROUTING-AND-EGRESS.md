# MRSN V1.0 — Routing and Egress (Route A)

## 1. Terms
Peer = overlay device. Relay = encrypted tunnel packet transport. Egress Gateway = authorized Internet forwarder. Routing Peer = substrate node forwarding to an approved network/resource. These roles are distinct.

## 2. Per-device modes
DIRECT, FIXED, AUTOMATIC, POLICY. Each device can have multiple approved egress candidates with primary/backup, manual pinning and exclusion. Online status alone does not authorize use.

## 3. Region groups
MAINLAND_CHINA, HONG_KONG, OVERSEAS. Region is assigned explicitly by owner. Country/city/ISP are metadata. Each region has default mode, candidate set, failure mode and destination rules.

## 4. Deterministic rule precedence
Evaluate in this order:
1. Any matching security deny/emergency isolation is a global veto.
2. For ordinary destination rules, scope order is DEVICE > GROUP > REGION > GLOBAL. The most specific matching rule is selected only within the first scope level that has a match.
3. If no destination rule matches, choose default egress from the narrowest configured scope: DEVICE > GROUP > REGION > GLOBAL.
4. If multiple rules at the same scope and same destination specificity produce different actions, validation fails. If a device belongs to multiple groups whose equal-precedence rules conflict, validation fails.

Within a scope, destination specificity is exact domain > longest domain suffix > longest CIDR prefix > any. Wildcard *.example.com matches subdomains but not apex example.com. Protocol and port are predicates, not independent precedence dimensions.

An `any` rule without a protocol or port predicate is the default egress of its scope (step 3). An `any` rule with a protocol or port predicate is a destination rule of the lowest specificity (step 2), not a scoped default.

Test vectors:
- HK region suffix rule routes example.com subdomains to US; device hk-07 default is SG: matching subdomain uses US, unmatched traffic SG.
- Same, device hk-07 has same suffix to JP: device rule wins.
- HK region exact api.example.com to US, device suffix *.example.com to JP: device scope wins.
- Same-scope same-specificity suffix to US and JP: reject conflict.

## 5. V1 matching and domain handling
Support exact FQDN, suffix/wildcard FQDN, IPv4/IPv6 CIDR, protocol/port as match predicates. Strict fail-closed domain routing uses explicit CONNECT/SOCKS proxy bound only to overlay addresses, with source identity and domain/port allowlists. If proxy is unavailable, request fails; it must not fall back direct.

IP-layer route policy focuses on CIDR and substrate Networks/resources. Defer arbitrary OS protocol/port policy routing (especially Windows system-wide steering). No TLS MITM. Shared CDN IPs cannot reliably identify a hostname; DoH/application-managed DNS may bypass system resolver.

## 6. Candidate eligibility and selection
Hard filters: approved Egress role; source authorized; destination allowed/reachable; region constraints satisfied; healthy and capacity available; no loop. V1 selection: configured primary/backup, health checks and latency. No active throughput probes or complex weighted score. Expose decision reason.

## 7. Stability
Use consecutive failure threshold, hysteresis and minimum dwell. Prefer new flows on new egress; do not promise migration of established TCP sessions. Health checks test actual destination with DNS/TCP/TLS where permitted. Fail-closed is default for sensitive destination. Fail-open requires explicit owner approval and audit.

## 8. IPv6 egress behavior
Every egress rule declares IPv6 mode: tunnel/translate via approved gateway, block, or direct. Default is BLOCK unless verified and explicitly allowed. No native IPv6 escape around an IPv4-only egress. Test DNS and packets on both families.

## 9. Loop prevention
V1 egress is one logical hop: source -> approved egress -> Internet. Relay may transport encrypted overlay underneath but is not another egress hop. Reject self-egress, A->B->A and recursive default-route loops.

## 10. Destination allowlists and compliance
Maintain versioned reusable destination sets. Before enabling a destination, owner must confirm the destination is lawful, provider-permitted and consistent with destination service terms. Do not design egress as a mechanism to evade geographic eligibility or access restrictions. If a service does not permit use from the user's actual location/account, mark it unsupported rather than route around that restriction.
