# MRSN V1.0 — Threat Model (Route A)

## Assets
Admin credentials, MRSN signing keys, device identities, substrate peer membership, MRSN policies, egress permissions, host firewall state, private DNS/service records, relay/egress capacity and audit records.

## Threat register
| ID | Threat | Required mitigation |
|---|---|---|
| T01 | Public scanning/exposed services | Provider + host firewall, default deny, no public SSH/RDP/DB after safe migration |
| T02 | Unauthorized enrollment | MRSN one-time approval gate, fingerprint comparison, device-key signature at token redemption, setup-key scope/expiry, rate limits |
| T03 | Admin takeover | Passkey/MFA, short sessions, at least two authenticators and offline recovery |
| T04 | Dynamic endpoint spoofing | Authenticated substrate identity; endpoint IP is not identity; freshness and audit |
| T05 | MITM | Substrate WireGuard identity, strict TLS validation, signed MRSN policy artifacts |
| T06 | Relay compromise | Relay transports encrypted overlay packets; no peer private keys |
| T07 | Egress open proxy | Separate Egress approval, exact allowlists, source identity, rate limits, no arbitrary targets |
| T08 | Lateral movement | Default deny, group/resource ACL, service-level authorization, rapid revoke/isolation |
| T09 | Controller compromise | Separate admin and overlay credentials; offline signing for high-impact MRSN changes where implemented; least privilege and backup |
| T10 | Malicious policy | Git review, deterministic compiler, conflict checks, signed revision, staged rollout/rollback |
| T11 | IPv6 bypass | v4/v6 firewall parity, per-rule IPv6 mode, packet/DNS leak tests |
| T12 | DNS poisoning/leak | Supported private DNS, constrained records, TTL and independent ACL |
| T13 | Relay abuse | Authenticated allocation, quotas, monitoring and no open relay |
| T14 | Proxy abuse | Bind to overlay only, source identity, domain/port allowlist, connection limits |
| T15 | Route loop | One logical egress hop and compile-time loop checks |
| T16 | Controller outage | Last-known-good policy, no privilege escalation, tested backup/restore |
| T17 | Supply chain | Pinned releases, signed packages, dependency lock, SBOM |
| T18 | Firewall lockout | Independent OS timer rollback, preserve management path, out-of-band recovery |

## Trust separation
NetBird overlay reachability is not login authorization. SSH/RDP/database credentials remain separate. NetBird Community Edition peer approval and traffic event features are not assumed; MRSN owns its approval/audit workflow.

## Recovery
Compromised peer: remove MRSN authorization, revoke substrate peer/policies, remove Egress/Relay roles, revoke sessions, preserve logs, rotate exposed credentials, rebuild/re-enroll.

Controller compromise: stop new enrollment and policy publishing, protect offline signing authority, rebuild from trusted artifacts, restore verified backup, rotate credentials and reconcile all peers.

## Required tests
Reject unapproved enrollment; reject token redemption without a valid device-key signature; deny revoked peers; prove Relay cannot decrypt payload; prevent open Egress proxy; verify IPv6 parity; reject stale endpoint identity claims; ensure DNS does not bypass ACL; reject route loops; rollback invalid firewall changes; prevent privilege escalation during controller outage; reject unsigned policy artifact.
