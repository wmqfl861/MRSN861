# MRSN Inventory — Fleet Record Contract

## Purpose
The inventory is the owner's record of the fleet: every MRSN device, the region and the groups it belongs to, the roles it holds, which devices act as egress gateways and what each of them may carry, which device may use which gateway, and the destination sets that rules and gateways refer to.

It is the single source that the policy compiler and the egress selector read for these facts. Before it existed, the strict mode of `mrsn-policy-check` took a flat list of IDs, a context could claim any region or group for a device, a conflict between two groups of one device was found only at evaluation time, the selector had no source for its authorization snapshot, and nothing could tell whether an egress rule could be used by any device at all.

The record is declarative and reviewed like the policy: it is desired state in Git. It is not an observation of the substrate and it does not replace the enrollment record. A region or a group is metadata: it never grants access and does not prove that a route exists.

## File
Package `internal/inventory`. Schema version 1. The shipped example is `examples/inventory.json`. The document below is a smaller one that is valid on its own; it is not the shipped file, and it does not validate the shipped policy, which also uses `hk-egress-02` and the set `docs-cidr`.

```json
{
  "version": 1,
  "groups": ["servers"],
  "devices": [
    { "id": "cn-server-01", "region": "CN-MAINLAND", "groups": ["servers"], "roles": ["PEER"] },
    { "id": "hk-server-02", "region": "HK", "groups": ["servers"], "roles": ["PEER"] },
    {
      "id": "hk-egress-01",
      "region": "HK",
      "roles": ["PEER", "EGRESS"],
      "egress": { "enabled": true, "destination_sets": ["corp-services"] }
    }
  ],
  "egress_grants": [
    { "source": "cn-server-01", "gateway": "hk-egress-01" },
    { "source": "hk-server-02", "gateway": "hk-egress-01" }
  ],
  "destination_sets": [
    {
      "id": "corp-services",
      "version": 1,
      "compliance_ref": "approvals/destinations/corp-example",
      "matchers": [ { "kind": "domain_suffix", "value": "*.corp.example" } ]
    }
  ]
}
```

`Parse` reads the document and rejects unknown fields, trailing content and duplicate keys, including keys that differ only by case. `New` validates it against the region registry and returns an `Inventory`. After `New` has returned, nothing in the package writes the data a constructed inventory was built from, and every accessor returns a copy, so changing a result never changes the inventory. The holder of the value can still overwrite the object itself, for example by assigning a reloaded inventory over it; another reader of the same object then sees the new state. A binding does not: it keeps its own copy (see Binding).

## Devices
- `id` is the MRSN device ID: it must match `^[A-Za-z0-9_-]{1,128}$`, it is listed once, and it is neither the substrate peer ID nor an address. Enrollment binds a request to this ID; the inventory is where a second device with the same ID is refused.
- `region` must resolve in the region registry. A code, a name or an alias is accepted, in any case, and is stored as the region's code.
- `groups` names groups that the `groups` list defines. A group is a set: it comes back sorted, and a group named twice is an error.
- `roles` must contain `PEER` and may add `RELAY`, `EGRESS` and `ROUTING_PEER`, in exactly that spelling. A lower-case or unknown role is an error, not normalized. No component acts on `RELAY` and `ROUTING_PEER` yet: the inventory reads a role for one thing, whether it makes the device an egress gateway, and that is `EGRESS`; the policy compiler and the egress selector act on no role of their own. They are still compared: `mrsn inventory reconcile` checks every role the inventory gives against the roles the owner approved, these included.
- `egress` is required of a device with the `EGRESS` role and is refused for every other device. It says whether the gateway is `enabled`, whether it `supports_ipv6`, and which `destination_sets` it forwards to. A flag that is left out is false: a gateway is not enabled, and does not carry IPv6, unless the inventory says so. A gateway forwards the destinations of its sets and nothing else.

## Egress grants
A grant authorizes one source device to use one gateway. The `EGRESS` role of the gateway and the grant are two separate approvals (DATA-MODEL, `egress_candidates`): a device may hold the role and be granted to nobody, and every grant names a device that holds the role. A device cannot be its own gateway (ROUTING-AND-EGRESS §9). A pair that is listed twice is an error.

A grant has no priority. Which gateway is the primary and which is the backup is the policy's decision, in the action of the rule.

## Destination sets
A destination set is a named, versioned list of destinations with the reference to the record in which the owner confirmed them (ROUTING-AND-EGRESS §10). A rule matches it by ID, and a gateway lists the sets it forwards to.

- `id` follows the device ID pattern and is listed once.
- `version` is at least 1. Changing what a set contains is a new version; the rules and the gateways that name the set keep their meaning otherwise.
- `compliance_ref` is required. It is the owner's confirmation that the destinations are lawful, provider-permitted and within the service terms, before egress is enabled to them.
- `matchers` is a non-empty list of `domain_exact`, `domain_suffix` and `cidr` matchers. They are validated and normalized like the matchers of a policy: a suffix is stored as `*.example.com`, a name is lowercased, a CIDR is masked and an IPv4-mapped prefix becomes its IPv4 form. Two spellings of one matcher are an error. A matcher carries no protocol or port: those are predicates of the rule that uses the set. `any` is refused, because it would route every destination through egress, and a set inside a set is refused.

## Validation
`New` reports one error at a time, in this order: the version, the groups, the destination sets, the devices, the grants. Everything a record refers to has to exist: a group of a device, a destination set of a gateway, both ends of a grant.

## What reads the inventory
- **The policy compiler.** `PolicyInventory()` returns the inventory as `policy.Inventory` reads it: the known scope IDs, the devices with the `EGRESS` role, the region and the groups of every device, the destination sets, the grants and the sets of each gateway. It is a copy, for a caller that compiles a policy itself; `CompileWithInventory` reads it; see [POLICY-COMPILER](POLICY-COMPILER.md).
- **The egress selector.** `Authorizations()` returns the grants as the snapshot `egress.Select` reads from `Request.GatewayAuthorizations`, and `GatewayCandidate(id)` the state of a gateway that the inventory defines. A running device reaches them through the binding described below. See [EGRESS-SELECTOR](EGRESS-SELECTOR.md).
- **The CLI.** `mrsn policy` loads the file for `--inventory`, and so does `mrsn inventory reconcile`, both through `LoadFiles`, which reads the inventory and the region registry from their paths. The flag requires `--regions`, because a device region is checked against the region registry.
- **Reconciliation.** `mrsn inventory reconcile` compares every device of the inventory with the enrollment records; see [RECONCILE](RECONCILE.md).

## Binding
`Inventory.Compile(policy)` compiles the policy against the private view of the inventory and returns a `Binding`: the compiled policy together with the inventory it was compiled against. There is no other way to make one. A compiled policy cannot be joined to an inventory afterwards, so it cannot be one that was compiled against a changed copy of the view, or against an earlier state of the inventory.

`Binding.Request(source, destination)` evaluates the policy for the source device and, for an egress decision, builds the request of the egress selector with that same device as its source; for any other decision the request is nil. The decision is therefore always made for the device the request names, and always against the inventory of the binding. What happens to the request afterwards is the caller's: it is writable, and the selector trusts the source it names, so the caller has to be sure that a request is used for the device it was made for. The primary and the backup of the action become the configured gateways of a FIXED selection, and the destination set of the decision becomes the tag. This is the one place where an action becomes a request, and it is the reason the compiler does not count the gateways of a rule as devices that can use it. The tag is the set that a winning rule matched by. An egress decision for which no winning rule matched by a set names none, because the rules that won use explicit matchers or are a bare `any` rule; a set rule may have matched and lost. Such a decision is returned with `ErrNoDestinationTag`.

The request carries the gateways in the state the inventory defines, the grants of the fleet, and the address family of a destination given as an IP literal. It carries no observation. The caller sets `Now` and `DirectAllowed`, sets `IsIPv6` for a destination given only as a DNS name, from the address the connection goes to, and adds health, reachability and a measurement to every candidate, before it calls `egress.Select`: a candidate without a current measurement is never eligible. When the device already uses a gateway, the caller also passes it as `CurrentGateway` with the time of its selection as `CurrentSince`. Without them the selector does not keep the minimum dwell, and may switch back to the primary as soon as it recovers.

A binding keeps its own copy of the inventory value and does not change. The maps and slices of an inventory are never written after `New`, so the copy shares them safely; what it keeps out is a reload that assigns a new inventory over the old object. A binding therefore keeps answering with what it was made from, and does not notice a new inventory. Who reloads the inventory compiles the policy against the new one and retires the old binding. A grant revoked in the new inventory reaches neither a request that the old binding already returned nor one it builds afterwards. A revocation that has to take effect at once needs the requests not yet executed to be evaluated again through the new binding.

## Limits
- The inventory is desired state. `mrsn inventory reconcile` checks it against the enrollment records, which device is `ACTIVE` and which roles were approved, and reports every disagreement ([RECONCILE](RECONCILE.md)). Nothing checks it against the substrate, and nothing writes it: it is edited and reviewed, and a device that the inventory lists and the enrollment store has never approved is reported, not refused by anything that evaluates policy.
- The inventory records no label, platform or substrate peer ID of a device. The enrollment record owns the peer ID.
- Destination sets belong to a gateway, not to a grant: a gateway forwards the same destinations for every source. A per-source destination set is not part of version 1.
- A grant may name a gateway that is not enabled. That is for a gateway that is being prepared.
- An A→B→A loop, where two devices are each other's gateway, is not detected here; only self-egress is.
- Validation shows that at least one device of a rule's scope is granted its gateway. The rule's own gateways do not count: the action is a FIXED selection (see the binding above), a gateway never uses itself, and a FIXED request that reaches the selection of a gateway is refused when its source is one of the configured gateways. Validation does not list the other devices of the scope. They cannot select the gateway; an eligible backup is used in its place, and otherwise the selector's failure behavior applies, which for an IPv4 request with no eligible candidate at all, FAIL_OPEN and `DirectAllowed` is a direct path (see [EGRESS-SELECTOR](EGRESS-SELECTOR.md), failure behavior).
