# Firewall Migration Planner

## Purpose

`internal/firewall` produces a declarative plan for reviewing a proposed migration of local SSH/RDP access from the public network to the overlay. There is no executor: `apply_enabled` is always `false` on generated plans. The planner does not query the host, change a firewall, or prove reachability. Exactly one platform section (`linux` or `windows`) is populated.

## Traffic paths

Inventory each management protocol and port on both IPv4 and IPv6. A port may be marked `INPUT` only when it is delivered locally to the inventoried host on that same protocol and destination port, with no alternate path outside the plan's scope. The planner rejects `FORWARD`, missing or unknown paths, mixed paths, and duplicate protocol/port entries. For example, Docker bridge publishing through DNAT may use `FORWARD` after translating the port; a local proxy or port remapping can also invalidate the declared path. Do not label an uncertain path `INPUT`. The planner does not infer paths from the service, OS, or port number.

## Linux (nftables): one new table

The plan describes creation of `inet mrsn_guard` only after that exact table is observed absent. It does not replace, merge into, or clean up a table from a previous plan. No existing public rules are needed as input or changed. The sole hook is `input`. For each planned protocol and port, the proposed table permits traffic from the appropriate overlay CIDRs arriving on the overlay interface to continue to the host's firewall and drops other matching traffic, except for the earlier `ct state established,related accept` rule. Existing sessions may survive; the plan is not a session revocation mechanism.

An accept in the MRSN table does not override a drop elsewhere. The table is designed to restrict new connections reaching the inventoried `input` path, not to open an overlay path or cover forwarding. The plan's `DELETE_TABLE` entry is conditional on proving that this transaction created the table and that it has not been replaced or received unrelated changes.

## Windows (Defender Firewall): scoped allow rules and exact state changes

A block rule takes precedence over a conflicting allow rule. This model relies on default inbound blocking and on disabling every applicable public allow rule, not on adding a broad block rule. The plan describes:

1. Creating one inbound allow rule per management protocol/port in the previously absent `MRSN Managed Rules` group. Each rule is scoped to the overlay interface and the overlay CIDRs of both address families.
2. Disabling only the inventoried public management rules whose recorded original state is enabled. It does not rewrite existing rule definitions. Originally disabled rules are recorded but neither disabled nor re-enabled by the plan.

Prospective rollback lists the rules to re-enable first, then the exact new overlay rules to remove. It never deletes the whole group. A rollback entry is not permission to change live state: an executor would have to establish which changes actually succeeded and confirm the same object and expected state before undoing each one. If no inventoried rule was enabled, no re-enable steps are generated.

## Inputs

`BuildMigrationPlan(h Host, o Options) (Plan, error)` returns no plan if a required precondition fails. Decoding `Host` JSON rejects unknown and duplicate keys (including case variants) and does not carry forward omitted fields from an earlier inventory.

| Input | Rule |
| --- | --- |
| `id`, `platform` | Required. The platform is `LINUX_NFTABLES` or `WINDOWS_DEFENDER_FIREWALL`. |
| `overlay_interface` | Linux: 1 to 15 ASCII characters, beginning with a letter or digit and followed by letters, digits, `.`, `_` or `-`. Windows: literal alias, up to 255 characters; letters, digits, combining marks, interior spaces and `-_.()#` are allowed. Wildcards, escaping and unsupported punctuation are refused. The executor would still need to resolve one exact adapter on the live host. |
| `overlay_cidrs` | At least one IPv4 and one IPv6 prefix. Identical networks are deduplicated after masking and the output is sorted. Distinct overlapping prefixes, including containment, and IPv4-mapped IPv6 prefixes are rejected before rendering either platform's plan. |
| `management_ports` | At least one entry with a `tcp` or `udp` protocol, a nonzero `port`, and explicit `path: INPUT`. No duplicate protocol/port pairs. |
| `managed_object` | Required observation with the precise platform `target` (`inet mrsn_guard` or `MRSN Managed Rules`), `state: ABSENT`, and `verified_at`, `operator`, and `evidence`. Observe the relevant firewall namespace or policy stores; an unavailable or inconclusive lookup is not evidence of absence. `PRESENT` and unknown or omitted states are refused, even if the object appears to belong to MRSN. |
| `existing_public_management_rules` | Windows only: a nonempty snapshot of exact inbound public allow rules, each with its observed `name` (Windows `Name`, not `DisplayName`) and an explicit boolean `enabled` (`false` is known; omission or `null` is not). Names are kept verbatim and limited to ASCII letters/digits, `-_.{}` and interior spaces. Case-insensitive duplicates, patterns, and collisions with planned overlay Names are rejected. This is an inventory assertion, not live resolution of a unique Windows rule. |
| `existing_public_management_rule_ids` | Legacy name-only input; a nonempty list is refused on Windows. Linux ignores both Windows rule inventory fields with a warning if supplied. |
| `overlay_connectivity_verified`, `console_recovery_verified` | Both checks require `verified_at`, `operator`, and `evidence`. These checks and the managed-object observation must be no older than 24 hours (`VerificationMaxAge`) relative to `Options.Now` and must not be dated in the future. |
| `Options.Now` | Required. The planner does not read the host clock. The value used for the verification checks is recorded as `evaluated_at`. |
| `Options.RollbackAfter` | Optional `*time.Duration`; `nil` defaults to five minutes. Explicit values must be whole seconds from 2 to 30 minutes inclusive; zero is invalid. |

## Plan structure

| Field | Content |
| --- | --- |
| `host_id`, `platform`, `stage`, `overlay_interface`, `overlay_cidrs`, `management_ports`, `managed_object`, `verified` | Inventoried or normalized inputs, including each port's path, the absence observation, and the connectivity and recovery checks. `stage` is `STAGED_MIGRATION_PLAN_ONLY`. |
| `evaluated_at` | Time the plan's evidence was evaluated against, in RFC 3339. |
| `linux` | One `table`, declarative `ruleset`, `hooks: ["input"]`, one prospective `LOAD_TABLE`, and one prospective `DELETE_TABLE`. |
| `windows` | `rule_group`, `allow_rules`, the `existing_public_management_rules` snapshot, and `disable_rule_ids` for only the previously enabled rule Names. Prospective steps are `ADD_RULES` and `DISABLE_RULE`; rollback is `RE_ENABLE_RULE` for changed rules followed by per-rule `REMOVE_RULE` entries for newly created rules. |
| `rollback_after` | Required duration string, such as `"5m0s"`, with the same bounds and precision as `Options.RollbackAfter`. Missing, null, numeric, zero, or out-of-range values do not default when reading a serialized plan. |
| `requires_manual_approval`, `apply_enabled` | `true` and `false` on generated plans. Reading JSON rejects unknown or duplicate fields, including case variants. It does not approve the plan or revalidate the inventory. |
| `warnings` | Limits and prerequisites for future application. |

## Execution-time requirements and limits

There is no executor, command generator, automatic cleanup, or rollback timer in this package. The planner's unit tests use static assertions only, including a byte comparison against the historical Linux review fixture. They do not prove real firewall behavior on either OS. Do not apply the plan or fixture as part of review.

A future executor would need to:

- Obtain manual approval for the exact, revalidated plan. Immediately before changes, confirm the actual host, listeners and paths (including both public and overlay paths for IPv4 and IPv6), protocol/port mappings, interface, and prefixes. Recheck overlay login and independent console recovery, keep the console open, and arm an independent rollback timer before the first change. Abort on missing evidence, ambiguity, or drift.
- Recheck that `inet mrsn_guard` is absent in the relevant host namespace or that `MRSN Managed Rules` has no rules in the relevant Windows policy stores. Create only if still absent; never merge, delete a leftover object, or adopt it by name. Guard against concurrent changes between checking and creating; abort if safe creation cannot be guaranteed.
- On Windows, confirm Defender Firewall is active with inbound blocked by default on all profiles; check for conflicting block rules, additional public allows, and rules whose disablement would affect unrelated services or access. Verify all new rule Names are unused, including outside the fixed group. Resolve each inventoried Name to one exact, mutable rule object in the intended policy store, with matching scope and original enabled state. Abort rather than applying to missing, ambiguous, policy-managed, or changed rules. Never select a rule by a wildcard or display name.
- Record the exact objects created, states actually changed, and identity and expected post-change state for each successful operation, including on partial failure. Restore only those originally enabled rules that this transaction disabled, and remove only the objects it created and can still identify without affecting unrelated state. If ownership or expected state cannot be established, stop and surface a conflict rather than deleting or restoring by name alone.
- Before any rollout, validate real dual-stack traffic and recovery on a canary, including UFW/Docker coexistence on Linux and effective profile and policy behavior on Windows. Overlay reachability does not replace NetBird/MRSN authorization. Never flush firewall rules, rewrite global policy, or change unrelated access to compensate.
