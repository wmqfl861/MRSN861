# MRSN Policy Compiler — Initial Implementation Contract

## Status
A non-privileged Go implementation exists in internal/policy and the command `mrsn policy`, which `mrsn-policy-check` runs too. It validates/evaluates JSON routing policy. It does not change host routes/firewalls, call NetBird, authorize network access or proxy traffic.

The compiler implements the local policy changes from CR-01, CR-02, CR-03, CR-07, CR-08, CR-09, CR-17, CR-18 and CR-23 of the independent review. CR-07's conflict between two groups of one device is found at compile time against the memberships of the inventory. CR-09's authorization of a source to use a gateway is checked against the grants of the inventory when a policy is validated; wiring the grants into the running selector is not part of the compiler. See the limits below before relying on policy validation for deployment.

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
- Rules of two different groups compete only for a device that is in both groups. With the memberships of the inventory that conflict is found at compile time; without an inventory it is rejected at evaluation time.
- A rule may match a destination set by its ID (`kind: set`). It then matches every member of the set and has, within its scope, the specificity of the member that matches: an exact name of the set beats a suffix written on another rule. Its protocol and port are predicates of every member. An allow rule and a deny rule can match by set alike. The decision names the set in `destination_set`, which is the tag the egress selector needs for the gateway; it is left out for a rule with explicit matchers and for the policy default. When allow rules of equal precedence tie and share one action, the decision names all of them in `rule_ids` and, in `destination_set`, the smallest set ID among those that matched by set: each of these sets is accepted by the gateways of the action, and the choice does not depend on the rule IDs. A deny rule is a veto that ends the evaluation: the decision names the first deny rule that matches, in the order of the policy, with its set. A consumer that decodes the command's output with unknown fields refused has to accept the new field.
- Egress must reference an approved gateway (see below), and a device of the rule's scope must be granted that gateway.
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
- The defaults are filled in at compile time, so a compiled decision carries the modes the selector needs. The tag is separate: `destination_set` is named by a rule that matches by set, including when such a rule ties with a rule with explicit matchers. An egress decision that no winning rule names a set for, one made only by rules with explicit matchers or by a bare `any` rule, cannot be turned into a selector request; the inventory's binding returns `ErrNoDestinationTag` for it.
- `ipv6_mode` is applied by the egress selector, not by the policy engine: the engine selects the action, and a destination given only as a DNS name has no address family here.
- The schema stays `version: 1`. `backup_gateway`, `failure_mode`, and `ipv6_mode` are optional. Older v1 egress policies without `compliance_ref` still require the migration below.

## Compliance reference
Every allow rule with an egress action needs `compliance_ref`: a non-empty reference to the record of the owner's confirmation of the destination. ROUTING-AND-EGRESS §10 requires the owner to confirm that a destination is lawful, provider-permitted and within the service terms before egress is enabled to it. The field is mandatory for all egress rules, not only cross-border ones: §10 requires the confirmation for every destination, cross-border rules are a subset of that, and a rule that was only "cross-border conditional" would be trivially bypassable. On other rules the field is optional.

A rule that matches by destination set refers to that confirmation through the set, so it needs no `compliance_ref` of its own. Every set has to carry one; a set without it makes the inventory invalid.

**Migrating older v1 egress policies:** The version number does not change, but an older egress rule without `compliance_ref` now fails validation. Before deploying such a policy:
1. Add the owner's recorded approval reference as `compliance_ref` to every allow rule with an egress action that lacks one. If there is no approval, obtain it or remove the egress rule; do not use a placeholder.
2. Validate the migrated policy in strict mode: `mrsn-policy-check validate --inventory inventory.json --regions regions.json policy.json`.

## Inventory and approved gateways
The inventory is the owner's record of the fleet; [INVENTORY](INVENTORY.md) defines the file. The compiler reads it as a `policy.Inventory`.

- `Compile(p)` is the permissive form and keeps working. The policy's `approved_gateways` is the set of approved egress gateways. Scope IDs are not checked, and a context is evaluated exactly as it is given: a rule that names a region, group or device no inventory knows compiles, and matches a context that claims the same ID. A destination set cannot be resolved, because only the inventory defines sets.
- `CompileWithInventory(p, inv)` is the strict form. The inventory lists the known region codes, groups, devices and the gateways that hold an approved EGRESS role. An egress gateway is a device of the inventory.
- Every scope ID of every rule must be in the inventory. Otherwise the compile fails with an error that names the rule and the unknown ID. A deny rule scoped to something that does not exist would otherwise compile unchecked.
- The inventory records the region and the groups of every device. A device without a membership, or a membership that names an unknown region or group, makes the inventory invalid. It does not make the check weaker.
- The approved egress gateways are the inventory's. `approved_gateways` in the policy must then be empty or a subset of that set. It grants nothing by itself.
- A region scope names a region code (`CN-MAINLAND`, `HK`, `MY`, `US`), compared case-insensitively. A policy class (`MAINLAND_CHINA`, `HONG_KONG`, `OVERSEAS`) is not a region code and is rejected as a region scope. This is question 2 of the review, implemented as the reviewer recommended. A separate scope type can be added when a rule needs to name a policy class.

### Contexts
`Inventory.ResolveContext` belongs to the strict form. It checks an evaluation context and completes it.

- A context must not name an unknown device, an unknown region code or an unknown group. Without this check a typo in the context would fall back to the broader scopes and still get a decision.
- For a device the inventory knows, the context must agree with the device's membership. A region other than the device's region, or a group the device is not in, is rejected.
- The returned context carries the whole membership of the device, also where the caller left a field out. A context without the region or a group of its device would skip the deny rules of that scope and could answer allow where the device is denied. `{"device_id": "hk-server-02"}` is therefore enough.
- `Evaluate` does all of this itself for a strict compile. The compiled policy keeps a private copy of the inventory it was compiled with, and checks and completes every context it is given. A caller of the Go API cannot leave the step out, and a later change to the caller's inventory does not change what the compiled policy checks against. `ResolveContext` is for a caller that wants the completed context, or its error, before it evaluates. The permissive compile has no inventory and evaluates the context as it is given.
- The inventory package turns decisions into selector requests only through a binding that it compiles itself against the private view of the inventory (`Inventory.Compile`, then `Binding.Request`); a compiled policy cannot be joined to an inventory afterwards. See [INVENTORY](INVENTORY.md), binding.
- Without a device, an empty field means no scope of that kind and is allowed.

### Egress rules against the inventory
Validation applies the conditions of ROUTING-AND-EGRESS §6 that it can decide from the inventory for the whole fleet. Each is checked for the primary and for the backup gateway:

- A device of the rule's scope must be granted the gateway. For a device scope that is the device itself. For a group, a region or the global scope it is enough that one device of the scope is granted; the other devices cannot select that gateway. An inventory without grants authorizes nobody.
- The gateways of the rule are not such devices. The primary and the backup of an action are a FIXED selection: the binding in the inventory package (`Inventory.Compile`, then `Binding.Request`) is the one place where an action becomes a selector request, and it always builds a FIXED one. A gateway never uses itself. A FIXED request that reaches the selection of a gateway, which is an IPv4 request or an IPv6 one in TUNNEL mode, is refused when its source is one of the configured gateways. A backup that only the primary gateway is granted is therefore rejected. The primary and the backup may be granted to different devices. This is a compatibility change: before the check, an inventory in which only the primary gateway itself was granted the backup compiled, although no device could have used that backup path.
- A rule that matches by destination set needs a gateway that accepts that set. A rule with explicit matchers names no set; its matchers are not compared with the sets of its gateway.

The scoped defaults (bare `any` rules with an egress action) are checked like any other egress rule.

These checks reject a rule that no device of its scope could use. They do not prove that a rule works. Reachability, health and measurements, the destination itself, and the gateway's own enforcement of its sets are not checked here.

## Command line
```
mrsn policy validate [--inventory inventory.json --regions regions.json] <policy.json>
mrsn policy evaluate [--inventory inventory.json --regions regions.json] <policy.json> <context.json> <destination.json>
```
- `mrsn-policy-check` is the same command under the name the CI and the runbooks use: `mrsn-policy-check validate`, and `mrsn-policy-check eval`. `eval` and `evaluate` are both accepted everywhere; the usage shows `evaluate`.
- `validate` prints `policy valid`. `evaluate` prints the decision as indented JSON. Every failure exits with status 2 and reports one error. Asking for help is not a failure: `help` before the subcommand, and `-h` or `--help` before the subcommand or among the flags after it, print the usage on stdout and exit with 0. The subcommand is read before any flag, so an unknown one is refused with a help flag as without it. After the first file a `--help` is taken as a file name, and a file may be called `help`.
- With `--inventory`, `evaluate` also checks the context against the inventory, completes it from the membership of its device, and exits with status 2 on an unknown device, region or group, or on a device that claims a region or a group it is not in.
- A policy that matches by destination set needs `--inventory`. Without one the command reports the set it cannot resolve.
- Flags come before the files.
- `--inventory` is the fleet inventory, see [INVENTORY](INVENTORY.md) and `examples/inventory.json`: every device with its region, groups and roles, the egress gateways and their constraints, the grants, and the destination sets. `--regions` is the region registry, `configs/regions.json`; its region codes are the known region scopes.
- `--inventory` requires `--regions`, otherwise region scopes and device regions would go unchecked. `--regions` alone is an error too.
- A flag that is passed with an empty value is not a flag that was left out: `--inventory ""` or `--regions ""` is an error. An automation with an empty variable must not end up in the permissive mode with exit status 0 for a policy nobody checked.
- Without `--inventory` both subcommands compile permissively: scope IDs are not checked, neither in the rules nor in the context. Each of them then prints exactly one line to stderr that says so and names the flags to use. stdout does not change. The line appears once the policy has been compiled, also when that compile reports an error. A command that fails before that prints only its own error.
- Every input file is decoded strictly: unknown fields, trailing content, and duplicate keys (including case variants) in any object are errors. The CLI uses `regions.Load` for `--regions` and `inventory.Parse` for `--inventory`, so direct loads enforce the same JSON rules.
- Every policy, context and destination document has to be a JSON object. Anything else, `null` or an empty file included, is one error: `the document must be a JSON object`. JSON `null` decodes into an empty context without an error; evaluated, that is a context of no scope, which answers from the global rules and the default as if the device had none. An upstream lookup that finds no device may well write `null`. For the same reason a context contains no `null` anywhere: `{"device_id": null}` decodes as an empty device ID and drops the device from the context. A scope is left out by leaving its field out. The empty object `{}` stays the way to preview the scopes of no device.

## Boundary
Route selection never grants access. Substrate ACL and service authorization remain separate.

## Current limitations
JSON only; no NetBird adapter; no DNS resolution; no route/firewall mutation; no OS protocol/port enforcement. The caller supplies the intended DNS name, IP address, or both. Shared CDN and encrypted DNS limitations remain.

Validation shows that at least one device of a rule's scope is granted its gateway. It does not report the other devices of that scope. They cannot select the gateway. An eligible backup is used in its place; otherwise the outcome is the selector's failure behavior: for an IPv4 request in a gateway mode with no eligible candidate at all, FAIL_OPEN together with `DirectAllowed` is a direct path, and everything else is an error (see [EGRESS-SELECTOR](EGRESS-SELECTOR.md), failure behavior). For IPv6, `IPv6Mode` decides, and TUNNEL with no eligible gateway is an error even with FAIL_OPEN. A rule with explicit matchers is not compared with the destination sets of its gateway, because it names no set. The shipped policy therefore matches every egress rule by set. The gateway's own enforcement of its sets, at run time, is not implemented: the inventory records what it should forward.

The grants and the destination sets reach the running selector only through the snapshot and the candidates that a caller supplies from the inventory (see [EGRESS-SELECTOR](EGRESS-SELECTOR.md)). Nothing installs a route, configures a gateway or proxies traffic from them. Whole-fleet loop detection and destination probes remain release requirements.

## Verification
go test ./..., go vet ./..., and both mrsn-policy-check commands on `examples/` are required, with `--inventory examples/inventory.json --regions configs/regions.json`. The permissive mode cannot read the shipped policy, which matches its egress rules by destination set; it is exercised on the same policy with those rules written out. Integration tests against pinned NetBird and real networks remain separate G0/G1 requirements.
