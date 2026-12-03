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
| Provider console exists | owner confirms yes |
| Console login/recovery tested | yes / no |
| Emergency access method | TBD |
| Firewall migration allowed | only after recovery test |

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
