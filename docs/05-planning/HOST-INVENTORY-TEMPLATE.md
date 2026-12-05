# MRSN Host Inventory Template

This template is provider-agnostic. A cloud vendor name is optional diagnostic metadata, not a dependency.

| Field | Value |
|---|---|
| Host label / MRSN ID | TBD |
| Region | CN / HK / MY / US / future region |
| OS | Windows 11 Pro / Ubuntu 24 LTS / Ubuntu 26 LTS |
| Public IPv4 | present / absent / dynamic |
| Public IPv6 | present / absent / dynamic prefix |
| Private/LAN routes | TBD |
| NAT / CGNAT | known / suspected / unknown |
| Outbound UDP | verified / blocked / unknown |
| Outbound TCP 443 | verified / blocked / unknown |
| Overlay enrolled | yes / no |
| Overlay interface | interface name, e.g. wt0 |
| Overlay CIDRs | IPv4: TBD / IPv6: TBD (both required; distinct prefixes must not overlap within a family) |
| Management ports to move behind the overlay | Each `protocol/port` plus observed path for both address families: `INPUT` (local on the inventoried port), `FORWARD`, or unknown/mixed. Example: `tcp/22 INPUT`. Only explicitly local `INPUT` is supported; check Docker publishing, translation and alternate paths. |
| Overlay connectivity verified | time / operator / evidence reference |
| Provider console exists | owner confirms yes |
| Console login/recovery tested | time / operator / evidence reference |
| Fixed MRSN firewall object observed | Linux: `inet mrsn_guard`; Windows: `MRSN Managed Rules`. Record exact target / `ABSENT`, `PRESENT`, or unknown / time / operator / evidence reference. Only verified `ABSENT` permits a plan; do not remove or adopt an existing object. |
| Existing public management allow rules | Windows only: record each exact rule `Name` (not `DisplayName` or a pattern), its policy store in the evidence, and its original `enabled: true` or `enabled: false`. Unknown state or ambiguous names block the plan. Include originally disabled rules; Linux needs no rule inventory. |
| Emergency access method | TBD |
| Firewall migration plan review | Plan-only; nothing is applied. Overlay, console, and managed-object checks must be current (at most 24 hours old and not future-dated). Revalidate paths and live ownership/state before any future application. |

## Current confirmed fleet-level facts
- 10–30 initial servers.
- Regions currently: mainland China, Hong Kong, Malaysia, United States.
- Future region additions must be data-driven.
- Windows Server Agent target: Windows 11 Pro.
- Linux target: Ubuntu 24 LTS and Ubuntu 26 LTS.
- Current known dynamic-IP hosts: mainland China.
- Cloud provider consoles exist according to owner; each console's recovery path still needs a canary drill.
- Core software must not require a particular provider SDK or API.

Do not store credentials, private keys, recovery codes or reusable enrollment tokens in this file. Use a secret manager or offline secure storage for those materials.
