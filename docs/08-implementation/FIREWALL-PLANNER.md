# Cross-platform Firewall Migration Planner

## Purpose
`internal/firewall` creates a declarative, reviewable plan for migrating SSH/RDP management access from existing public firewall rules to the private overlay. It supports Linux nftables and Windows Defender Firewall as target backends, but does not execute changes.

## Mandatory preconditions
- Overlay connectivity has been verified.
- Out-of-band provider-console recovery has been tested.
- Overlay interface and IPv4/IPv6 CIDRs are explicit.
- Management protocols/ports are explicit.
- Exact IDs of existing public management rules have been inventoried.
- Rollback window defaults to five minutes and is constrained to 2–30 minutes.

## Transaction plan
1. Add MRSN-owned overlay management allow rules.
2. Disable only exact pre-inventoried public management rule IDs.
3. Rollback removes only MRSN-owned rules and re-enables exactly those existing rules.
4. Manual approval is mandatory; ApplyEnabled remains false.

## Safety boundary
No shell/PowerShell commands, firewall mutation, global flush, default-policy replacement or provider API calls are produced. A future executor must implement independent systemd/Task Scheduler rollback, idempotent state snapshots, IPv4/IPv6 verification, UFW/Docker coexistence tests, Windows firewall profile checks and canary recovery before enabling Apply.
