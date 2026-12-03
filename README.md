# MRSN861 — Multi-Region Secure Network

MRSN is a planned zero-trust private networking and intelligent service-access platform for servers and devices distributed across mainland China, Hong Kong, the United States, Malaysia, and other regions.

**Current status:** documentation and architecture planning only. No production implementation or network-feasibility test is claimed by this repository yet.

## Project goals

- Securely connect Windows 11, Ubuntu 24.04/26.04, Linux, and administrator mobile devices.
- Use stable device identities independent of public IPv4/IPv6 addresses.
- Prefer direct WireGuard connectivity; fall back to encrypted relays when direct paths fail.
- Apply default-deny, least-privilege device and service access policies.
- Let each approved node select one or more relay and Internet-egress candidates.
- Support automatic path selection using measured latency, loss, jitter, throughput, load, and destination reachability.
- Provide region policies for **Mainland China**, **Hong Kong**, and **Overseas**.
- Support destination-specific routing by domain, IP/CIDR, protocol, port, and service.
- Support IPv4, IPv6, dynamic addresses, NAT/CGNAT access, private DNS, and private service publishing.
- Provide one authenticated management console for server inventory, SSH/RDP access, policy, monitoring, and audit.

## Documentation

| Document | Purpose |
|---|---|
| [Requirements (PRD)](docs/01-requirements/PRD.md) | Consolidated user requirements, scope, assumptions, acceptance criteria |
| [Architecture](docs/02-architecture/ARCHITECTURE.md) | Control/data planes, agents, relays, gateways, management entry |
| [Routing and egress](docs/02-architecture/ROUTING-AND-EGRESS.md) | Multi-exit routing, regional policies, domain rules, path selection |
| [IPv4/IPv6 and dynamic access](docs/02-architecture/IPV6-DYNAMIC-ACCESS.md) | Dual stack, dynamic endpoints, NAT traversal, private DNS and service publishing |
| [Security threat model](docs/03-security/THREAT-MODEL.md) | Assets, threats, trust boundaries, mitigations, recovery |
| [Data model](docs/04-interfaces/DATA-MODEL.md) | Initial entities and relationships |
| [Control API](docs/04-interfaces/CONTROL-API.md) | Proposed control-plane operations and protocol principles |
| [Development plan](docs/05-planning/DEVELOPMENT-PLAN.md) | Phases, dependencies, deliverables, gates and acceptance |
| [Network feasibility plan](docs/05-planning/NETWORK-FEASIBILITY.md) | Cross-region and platform validation matrix |
| [Architecture decisions](docs/06-decisions/DECISIONS.md) | Key decisions and open questions |

## Important architecture principles

1. **Device identity is not an IP address.** A device UUID and cryptographic identity remain stable while its public IPv4/IPv6 endpoints change.
2. **Control plane is not the data plane.** The controller coordinates identities and policy; ordinary traffic should not hairpin through it.
3. **Relay is not egress.** A relay forwards encrypted tunnel packets; an egress gateway intentionally forwards authorized traffic to the Internet. Roles and permissions are separate even when one host runs both.
4. **Default deny.** DNS discovery does not grant access. Every device/service flow must pass policy enforcement.
5. **No custom cryptography.** Reuse mature protocols and implementations; do not invent a VPN protocol.
6. **Safe network changes.** Firewall and route changes require staged validation, rollback, and out-of-band recovery.
7. **No unsupported connectivity assumptions.** Mainland-to-overseas reachability, UDP availability, NAT behavior, and destination access must be measured in the actual environments.

## Initial target environment

- 10–30 servers initially.
- Windows 11, Ubuntu 24.04, Ubuntu 26.04.
- Regions: mainland China, Hong Kong, overseas.
- Administrator clients: Windows, Linux, Android, iOS.
- Network types: public/static/dynamic IPv4, public/static/dynamic IPv6 and delegated prefixes, private LAN, NAT and CGNAT.

## Status and scope discipline

This repository currently contains a **design baseline**, not a completed product. The feasibility phase must precede production firewall changes or broad deployment. Any estimate or performance target in planning documents is a target to validate, not a measured result.

## Suggested first milestone

Complete Phase 0 network feasibility and threat-model review. Do not automatically close SSH/RDP or change production firewall rules until a verified management path and recovery method exist.
