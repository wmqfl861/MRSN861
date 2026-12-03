# MRSN V1.0 — Security Threat Model

## 1. Assets
Administrator credentials/sessions; device identity keys/certificates; overlay membership; access policy; controller signing authority; routing/egress policy; SSH/RDP sessions; private DNS/service registry; relay/egress capacity; audit and recovery data.

## 2. Adversaries
Internet scanners, credential attackers, compromised managed hosts, compromised relay/egress hosts, malicious insiders, stolen admin devices and attackers on public network paths. Public IPs and DNS names must be assumed discoverable.

A fully compromised host may tamper with its local Agent/firewall. Use provider firewalls, isolation and revocation as defense in depth.

## 3. Threat register

| ID | Threat | Main mitigations |
|---|---|---|
| T01 | Internet scanning/exposed services | Default-deny provider and host firewalls; minimize listeners; no public SSH/RDP/database |
| T02 | Unauthorized enrollment | One-time short-lived token, approval, device key, mTLS, replay protection, rate limit |
| T03 | Admin credential theft | Passkey/WebAuthn, MFA, device-bound session, expiry, revocation and alerts |
| T04 | Endpoint spoofing/DDNS hijack | Identity-authenticated update, monotonic version, freshness, rate limit |
| T05 | Man-in-the-middle | WireGuard identity, strict TLS verification, cert lifecycle, signed config |
| T06 | Relay compromise | Opaque encrypted forwarding, no peer private keys, quotas and monitoring |
| T07 | Egress compromise/open proxy | Separate role, source/destination ACL, anti-spoofing, rate limits and audit |
| T08 | Lateral movement | Default deny, service ACL, one-way initiation, device isolation/revocation |
| T09 | Controller compromise | Hardened host, protected signing key, DB least privilege, encrypted backups, recovery |
| T10 | Malicious policy change | Versioning, simulation, conflict detection, staged apply, rollback and audit |
| T11 | IPv6 bypass | IPv4/IPv6 firewall parity, leak tests, explicit IPv6 state, no implicit global IPv6 allow |
| T12 | DNS poisoning/leak | Authenticated private DNS, identity-bound records, TTL, ACL at destination |
| T13 | NAT/relay abuse | Authenticated relay sessions, quotas, rate limits, no open relay |
| T14 | Service proxy abuse | Explicit registry, exact allowlist, destination ACL, connection limits |
| T15 | Route loop/hijack | Policy compiler, one logical egress hop, signed route config, loop detection |
| T16 | Controller outage/partition | Cached signed config, existing tunnel continuity, no privilege escalation |
| T17 | Supply-chain compromise | Signed releases, pinned dependencies, SBOM, provenance, staged rollout |
| T18 | Firewall lockout | Backup, timed rollback, preserve management path, out-of-band console, canary |

## 4. Key handling
Device private keys remain on device. WireGuard keys are separate from device identity credentials. Admin passkeys are not shared with servers. Controller signing keys require protection separate from ordinary database data. Enrollment tokens are single-use and short-lived; store hashes where possible. Never log secrets. Test rotation and revocation.

## 5. Policy enforcement
Compiler validates source identity/role, destination/service, protocol/port, region, egress authorization, precedence/conflict, loops, IPv4/IPv6 parity and failure mode. Agents enforce signed policy. DNS and route choice never substitute for authorization.

## 6. Incident response
Compromised node: isolate, revoke certificate/peer access, remove relay/egress roles, revoke sessions, preserve audit, rotate exposed credentials, rebuild and re-enroll.

Controller compromise: disable new enrollment/high-risk policy publishing, protect signing authority, rebuild from trusted artifacts, restore verified backup, rotate affected credentials and reconcile Agents.

## 7. Required tests
Reject unauthorized enrollment; block revoked device; prove relay cannot decrypt payload; prevent open egress proxy; prevent IPv6 bypass; reject stale endpoint replay; enforce ACL after DNS resolution; prevent unregistered service publication; reject route loops; rollback invalid firewall change; prevent privilege escalation during controller outage; reject unsigned update.
