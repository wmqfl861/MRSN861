# Firewall Migration Planner

## Purpose
`internal/firewall` produces a declarative, reviewable plan for moving SSH/RDP management access from the public network to the private overlay. It executes nothing: `apply_enabled` is always `false`, and there is no executor.

The two platforms get different models, because their firewalls behave differently (CR-06). A plan carries exactly one platform section, `linux` or `windows`; the other is `null`.

## Linux (nftables): one additive table
A `drop` in any nftables table is final, and an `accept` in one table only ends the evaluation of that table. An MRSN table can therefore close a port, but it cannot open one, and no rule owned by anyone else has to be touched.

The plan adds exactly one MRSN-owned table and nothing else. For the overlay interface `wt0`, the overlay `100.96.0.0/16` and `fd00:1234::/64`, and TCP ports 22 and 3389, `linux.ruleset` is:

```nft
table inet mrsn_guard {
  set overlay4 { type ipv4_addr; flags interval; elements = { 100.96.0.0/16 } }
  set overlay6 { type ipv6_addr; flags interval; elements = { fd00:1234::/64 } }
  set mgmt_tcp { type inet_service; elements = { 22, 3389 } }

  chain input {
    type filter hook input priority -10; policy accept;
    ct state established,related accept
    iifname "wt0" ip saddr @overlay4 tcp dport @mgmt_tcp accept
    iifname "wt0" ip6 saddr @overlay6 tcp dport @mgmt_tcp accept
    tcp dport @mgmt_tcp drop
  }
}
```

- Sets are built per address family (`overlay4`, `overlay6`) and per protocol (`mgmt_tcp`, `mgmt_udp`). A protocol without ports gets no set and no rules.
- For each protocol: accept from the overlay CIDRs when the packet arrives on the overlay interface, for IPv4 and for IPv6; then drop from everywhere else.
- `ct state established,related accept` keeps sessions that were established before the table was loaded, so an administrator can verify overlay login from a second session.
- `policy accept` and no other chain: whatever the table does not match is left to the host's own firewall. Existing rules are neither needed as input nor changed; `existing_public_management_rule_ids` is not used on Linux. When IDs are supplied anyway, the plan adds a warning that lists them and says why nothing references them.
- Rollback is one step: delete the table.

What the table guarantees, and what it does not:

- It closes the management ports to new public connections on the input path, whether or not the host runs a host firewall.
- It does not open the overlay. If the host's own firewall does not already allow the management ports from the overlay, loading the table closes the public path without opening the overlay path. This is why overlay connectivity must be verified first and why the rollback timer is mandatory.
- Only the input hook is filtered (`linux.hooks` is `["input"]`). Ports published by Docker, or by anything else that DNATs them, arrive on the forward path with the port already rewritten. The input rules do not apply to them, so they stay publicly reachable. Matching `ct original proto-dst` in a forward chain is a sketch that the reviewer only syntax-checked and never executed; the planner does not generate it. Check every canary for published management ports.

## Windows (Defender Firewall): scoped allow rules plus disabling inventoried rules
Inbound is blocked by default, allow rules are exceptions, and a block rule takes precedence over any conflicting allow rule ([rule precedence as documented by Microsoft](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules)). MRSN therefore cannot close a port with a block rule of its own, and "block all, then allow the overlay" does not work.

The plan keeps two parts:

1. Add one inbound allow rule per management port in the rule group `MRSN Managed Rules`. Every rule is scoped to the overlay interface, the overlay CIDRs of both families, and one protocol and port. There is no rule without that scope.
2. Disable exactly the inventoried public management rules (`existing_public_management_rule_ids`). They are disabled, not rewritten.

Rollback re-enables exactly those rules first, then removes the `MRSN Managed Rules` group. Restoring the public path first means a rollback that stops halfway has already brought the emergency access back.

The planner cannot check three preconditions, so the executor has to:

- Windows Defender Firewall is the active firewall.
- Inbound is blocked by default on every profile. With a third-party firewall or an allow-by-default profile, disabling allow rules does not close the port.
- No explicit block rule overlaps the management ports. For the same reason that MRSN cannot use a block rule, such a rule would cut the overlay path as well.

## Inputs
`BuildMigrationPlan(h Host, o Options) (Plan, error)` refuses the plan, rather than warning, when an input is missing or invalid.

| Input | Rule |
| --- | --- |
| `id`, `platform` | Required. Platform is `LINUX_NFTABLES` or `WINDOWS_DEFENDER_FIREWALL`. |
| `overlay_interface` | Linux: 1 to 15 characters, starting with a letter or digit, then letters, digits, `.`, `_` or `-`. The name is interpolated into the ruleset, so quotes, backslashes, whitespace and the nftables wildcards `*` and `?` are rejected. Windows: the interface alias, up to 255 characters, without leading or trailing whitespace and without control characters. |
| `overlay_cidrs` | At least one IPv4 prefix and one IPv6 prefix. Prefixes are masked, sorted and deduplicated. IPv4-mapped IPv6 prefixes are rejected. |
| `management_ports` | At least one; protocol `tcp` or `udp`; nonzero port; no duplicates. |
| `existing_public_management_rule_ids` | Windows: required, non-empty and unique; trimmed and sorted. Linux: not used; supplied IDs produce a warning and nothing else. |
| `overlay_connectivity_verified`, `console_recovery_verified` | Records with `verified_at`, `operator` and `evidence` (a reference to the record of the check, such as a ticket or a log file). Both are required. Neither may be dated in the future, and each must be dated within 24 hours (`VerificationMaxAge`) before `Options.Now`. |
| `Options.Now` | Required; a zero value is refused. The planner never reads the system clock, so the same inputs always produce the same plan. `Now` is the time the 24-hour window is judged against and is recorded in the plan as `evaluated_at`. |
| `Options.RollbackAfter` | A whole number of seconds between 2 and 30 minutes. The default is 5 minutes. |

## Plan structure

| Field | Content |
| --- | --- |
| `host_id`, `platform`, `stage`, `overlay_interface`, `overlay_cidrs`, `management_ports`, `verified` | The normalized inputs and the verification records, echoed for review. `stage` is always `STAGED_MIGRATION_PLAN_ONLY`. |
| `evaluated_at` | The `Options.Now` the verification window was judged against, as RFC 3339. |
| `linux` | `table`, `ruleset` (the declarative nftables text), `hooks`, `steps` (one `LOAD_TABLE`) and `rollback` (one `DELETE_TABLE`). `null` in a Windows plan. |
| `windows` | `rule_group`, `allow_rules`, `disable_rule_ids`, `steps` (one `ADD_RULES`, then one `DISABLE_RULE` per rule ID) and `rollback` (one `RE_ENABLE_RULE` per rule ID, then one `REMOVE_RULES`). `null` in a Linux plan. |
| `rollback_after` | A duration string such as `"5m0s"`, not a count of nanoseconds. |
| `requires_manual_approval`, `apply_enabled` | Always `true` and `false`. |
| `warnings` | Shared warnings first, then the warnings of the plan's own model. On Linux, a warning about supplied rule IDs comes last. |

## Verification status
- The planner's output has not been executed on nftables or on Windows.
- For a TCP-only input, the generated ruleset is byte-identical to the table in the reviewer's `proposed.nft`. `TestValidatedTableIsTheReviewerEvidenceFile` compares the two whenever that evidence is checked out. The reviewer syntax-checked that file with nftables 1.0.9 and executed the same structure in a network namespace with substituted parameters: the loopback interface stood in for the overlay interface, port 2222 for the management ports and `127.0.0.0/8` for the IPv4 overlay. Sources: [the review, CR-06](../09-review/INDEPENDENT-CODE-REVIEW-2026-12-03.md) and [the nftables evidence](../09-review/evidence-2026-12-03/nft/).
- The UDP variant and sets with several prefixes are covered only by tests against hand-written expected text.
- Whether `ct state established,related accept` behaves as intended on a real host depends on connection tracking and has not been measured.

## Safety boundary
No shell or PowerShell command is generated, nothing is executed, and there is no global flush, default-policy replacement or provider API call. A future executor must implement all of the following before enabling apply:

- Manual approval of the exact plan.
- An independent rollback timer (systemd timer, Task Scheduler) armed for `rollback_after` before the first change.
- On Linux, loading into a clean `inet mrsn_guard`: `nft -f` merges into a table that already exists, so a leftover table from an aborted run must be deleted first. Nothing but MRSN may ever put rules into that table, and rollback deletes only that table.
- On Windows, aborting when any inventoried rule ID is missing, instead of guessing which rule it was.
- UFW/Docker coexistence tests, the Windows profile checks and a canary recovery drill.
