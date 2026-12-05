# MRSN Policy Compiler — Initial Implementation Contract

## Status
A non-privileged Go implementation exists in internal/policy and CLI cmd/mrsn-policy-check. It validates/evaluates JSON routing policy. It does not change host routes/firewalls, call NetBird, authorize network access or proxy traffic.

The compiler implements the local policy changes from CR-01, CR-02, CR-03, CR-07, CR-08, CR-09, CR-17, CR-18 and CR-23 of the independent review. CR-07's cross-group conflict check still depends on membership data; CR-09's runtime role-to-gateway authorization is not part of the compiler. See the limits below before relying on policy validation for deployment.

## Deterministic rules
Evaluation follows ROUTING-AND-EGRESS §4, in this order:
- Any matching security deny is a veto across all scopes.
- Destination rules: exact domain, domain suffix and CIDR matchers, plus an `any` matcher that carries a protocol or port predicate. The narrowest scope with a match wins, scope order DEVICE > GROUP > REGION > GLOBAL. Within that scope: exact domain > longest domain suffix > longest CIDR prefix > `any`.
- If no destination rule matches, the scoped defaults compete. A scoped default is an allow rule with a bare `any` matcher, without protocol or port predicate. The narrowest scope wins.
- If there is neither, the policy default applies.
- Wildcard *.example.com matches subdomains, not example.com.
- A suffix needs at least two labels below the wildcard: `*.example.com` is accepted, `*.com` is rejected at compile time.
- Protocol/port are predicates, not separate precedence dimensions. A rule with a predicate therefore overlaps the same rule without one.
- Two allow rules of one scope with the same matcher kind and value and overlapping predicates but different actions are a compile-time error (§4 step 4). Actions differ when any field differs: kind, gateway, backup gateway, failure mode or IPv6 mode.
- A bare `any` rule is a scoped default and a predicated `any` rule a destination rule. They never compete, so they are not a conflict.
- Rules of two different groups compete only for a device that is in both groups. The inventory does not record memberships, so this conflict cannot be found at validation time. It is rejected at evaluation time instead.
- Egress must reference an approved gateway (see below).
- Default action can be direct or deny, not egress.

Evaluation, the conflict check and the inventory compare scopes the same way: region codes case-insensitively, group and device IDs exactly.

## Destination validation
Evaluate validates the destination once, before any rule is looked at. The result therefore never depends on which rules are in scope.
- Supply a DNS name in `domain`, an IP literal in `ip`, or a DNS name and its IP together. DNS names are normalized (surrounding whitespace and a trailing dot removed, lowercased). Malformed names are errors in every scope.
- IP literals and all-decimal dotted quads are rejected in `domain`, even if `ip` is also supplied. A literal address belongs only in `ip`, in standard IPv4 or bare IPv6 syntax. Use a `cidr` rule, not `domain_exact`, to match an address (use `/32` for one IPv4 address or `/128` for one IPv6 address).
- The caller must classify the effective host before evaluation. If the caller accepts alternate address spellings, it must convert them to standard IP syntax and supply `ip`, rather than passing the spelling as a DNS name. Evaluation does not resolve DNS or interpret URL syntax.
- `::ffff:10.1.2.3` is the same destination as `10.1.2.3` and hits the same rules. A rule CIDR written as an IPv4-mapped prefix (`::ffff:10.0.0.0/104`) is normalized to its IPv4 form as well.
- An address with a zone (`fe80::1%eth0`) is an error. It is never routed.
- The protocol must be tcp or udp (case-insensitive) or absent.
- If the policy has any rule with a protocol or port predicate, the destination must carry both protocol and port. Otherwise evaluation fails. A deny rule with predicates can thus not be skipped by leaving a field out. Such a policy cannot evaluate a destination whose port is unknown.

## Egress action
```
"action": { "kind": "egress", "gateway": "hk-egress-01", "backup_gateway": "hk-egress-02", "failure_mode": "FAIL_CLOSED", "ipv6_mode": "BLOCK" }
```

| Field | Values | Default |
| --- | --- | --- |
| `gateway` | required, must be approved | none |
| `backup_gateway` | optional, must be approved and differ from `gateway` | none |
| `failure_mode` | `FAIL_CLOSED`, `FAIL_OPEN` | `FAIL_CLOSED` |
| `ipv6_mode` | `BLOCK`, `TUNNEL`, `DIRECT` | `BLOCK` |

- `backup_gateway`, `failure_mode` and `ipv6_mode` are only valid with `kind: egress`. An unknown value is a compile error.
- The defaults are filled in at compile time, so a decision always carries everything the egress selector needs.
- `ipv6_mode` is applied by the egress selector, not by the policy engine: the engine selects the action, and a destination given only as a DNS name has no address family here.
- The schema stays `version: 1`. `backup_gateway`, `failure_mode`, and `ipv6_mode` are optional. Older v1 egress policies without `compliance_ref` still require the migration below.

## Compliance reference
Every allow rule with an egress action needs `compliance_ref`: a non-empty reference to the record of the owner's confirmation of the destination. ROUTING-AND-EGRESS §10 requires the owner to confirm that a destination is lawful, provider-permitted and within the service terms before egress is enabled to it. The field is mandatory for all egress rules, not only cross-border ones: §10 requires the confirmation for every destination, cross-border rules are a subset of that, and a rule that was only "cross-border conditional" would be trivially bypassable. On other rules the field is optional.

**Migrating older v1 egress policies:** The version number does not change, but an older egress rule without `compliance_ref` now fails validation. Before deploying such a policy:
1. Add the owner's recorded approval reference as `compliance_ref` to every allow rule with an egress action that lacks one. If there is no approval, obtain it or remove the egress rule; do not use a placeholder.
2. Validate the migrated policy in strict mode: `mrsn-policy-check validate --inventory inventory.json --regions regions.json policy.json`.

## Inventory and approved gateways
- `Compile(p)` is the permissive form and keeps working. The policy's `approved_gateways` is the set of approved egress gateways. Scope IDs are not checked: a rule that names a region, group or device that does not exist compiles and can never match.
- `CompileWithInventory(p, inv)` is the strict form. The inventory lists the known region codes, groups, devices and the gateways that hold an approved EGRESS role.
- Every scope ID of every rule must be in the inventory. Otherwise the compile fails with an error that names the rule and the unknown ID. A deny rule scoped to something that does not exist would otherwise compile and never match.
- `Inventory.CheckContext` belongs to the strict form. It rejects an evaluation context that names an unknown device, an unknown region code or an unknown group. An empty field means no scope of that kind and is allowed. Without this check a typo in the context would fall back to the broader scopes and still get a decision.
- A device can appear in a context only if it is in `devices`. An egress gateway that is also evaluated as a device has to be listed there too.
- The approved egress gateways are the inventory's. `approved_gateways` in the policy must then be empty or a subset of that set. It grants nothing by itself.
- A region scope names a region code (`CN-MAINLAND`, `HK`, `MY`, `US`), compared case-insensitively. A policy class (`MAINLAND_CHINA`, `HONG_KONG`, `OVERSEAS`) is not a region code and is rejected as a region scope. This is question 2 of the review, implemented as the reviewer recommended. A separate scope type can be added when a rule needs to name a policy class.

## Command line
```
mrsn-policy-check validate [--inventory inventory.json --regions regions.json] <policy.json>
mrsn-policy-check eval [--inventory inventory.json --regions regions.json] <policy.json> <context.json> <destination.json>
```
- `validate` prints `policy valid`. `eval` prints the decision as indented JSON. Every failure exits with status 2 and reports one error.
- With `--inventory`, `eval` also checks the context against the inventory and exits with status 2 on an unknown device, region or group.
- Flags come before the files.
- `--inventory` is the owner's inventory: `version`, `groups`, `devices` and `egress_gateways`, see `examples/inventory.json`. `--regions` is the region registry, `configs/regions.json`; its region codes are the known region scopes.
- `--inventory` requires `--regions`, otherwise region scopes would go unchecked. `--regions` alone is an error too.
- Without `--inventory` both subcommands compile permissively: scope IDs are not checked, neither in the rules nor in the context. Each of them then prints exactly one line to stderr that says so and names the flags to use. stdout does not change. The line appears once the policy has been compiled, also when that compile reports an error. A command that fails before that prints only its own error.
- Every input file is decoded strictly: unknown fields, trailing content, and duplicate keys (including case variants) in any object are errors. The CLI uses `regions.Load` for `--regions`, so direct registry loads enforce the same JSON rules.

## Boundary
Route selection never grants access. Substrate ACL and service authorization remain separate.

## Current limitations
JSON only; no NetBird adapter; no DNS resolution; no route/firewall mutation; no OS protocol/port enforcement. The caller supplies the intended DNS name, IP address, or both. Shared CDN and encrypted DNS limitations remain.

The inventory records no memberships: it does not know which region or which groups a device belongs to. A context can therefore name a known device with a region or a group it does not belong to, and a conflict between two groups is not found at validation time.

## Verification
go test ./..., go vet ./..., and both mrsn-policy-check commands on `examples/` are required, with and without `--inventory examples/inventory.json --regions configs/regions.json`. Integration tests against pinned NetBird and real networks remain separate G0/G1 requirements.
