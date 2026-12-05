# MRSN Egress Selector — Initial Implementation Contract

## Purpose
Select an already-authorized egress candidate from supplied health measurements. This pure decision component does not probe networks, install routes, configure WireGuard, proxy traffic or grant authorization. The caller supplies the clock (`Request.Now`); the package never reads the system clock, so the same request always yields the same decision.

## Modes
- DIRECT: explicit local direct route, subject to the address-family rules below.
- FIXED: configured primary, then ordered configured backups, among eligible candidates. Every configured ID must name a candidate, be configured once and not be the source device. A device configured as its own gateway is a loop by construction, so it is an error and not a reason to fail over to a backup. These are checked when the request reaches the selection of a gateway: an IPv6 request in BLOCK mode, or in DIRECT mode with the permission to go direct, is answered before that. An eligible configured backup already in use may be kept until its minimum dwell expires, even if the primary recovers. A gateway outside the current primary/backup list is never eligible in FIXED, including for dwell.
- AUTOMATIC: lowest measured latency among eligible candidates.
- POLICY: caller supplies candidates filtered by destination policy; same deterministic ranking as AUTOMATIC.

A policy action is used as a FIXED selection. The primary and the optional backup of an egress action are the configured gateways, in that order. `Inventory.Compile` compiles a policy against the inventory it belongs to, and `Binding.Request` evaluates it for a device and builds the request this way; it is the only place where an action becomes one. POLICY mode is for a caller that narrows candidates to the gateways that accept a destination set, without a rule that names a primary and a backup.

`Candidates` must contain every configured gateway in its current state, even if ineligible. `Candidate.ID`, `SourceDevice`, `PrimaryGateway`, `BackupGateways` and `CurrentGateway` use the same canonical identifiers and are compared exactly. `Decision.Considered` counts eligible candidates, restricted to the configured primary/backup list in FIXED.

The caller supplies `Request.GatewayAuthorizations` (`map[string]map[string]bool`) from a trusted authorization snapshot (DATA-MODEL `egress_candidates`). Only `GatewayAuthorizations[SourceDevice][Candidate.ID] == true` satisfies the authorization check for that exact pair. Nil maps, absent keys and false values deny the pair; IDs are case-sensitive, with no trimming or wildcard expansion. Candidate presence and `Approved` alone do not authorize a source. The caller must authenticate the source and refresh grants when authorization changes; the selector consumes the supplied snapshot, not an authorization store.

The snapshot comes from the inventory ([INVENTORY](INVENTORY.md)): `Inventory.Authorizations()` returns every grant of the fleet, and `Inventory.GatewayCandidate(id)` the state of a gateway as the inventory defines it. A candidate built that way carries the gateway's ID, its approval, whether it is enabled, whether it supports IPv6 and the destination sets it accepts. `Healthy`, `Reachable`, `LatencyMS`, `LossPercent`, `LoadPercent` and `MeasuredAt` are observations: they are zero in the inventory's candidate and exclude the gateway until the caller adds a current measurement. `Request.Destination` is the tag a gateway must list, and for a rule that matches by destination set that tag is the ID of the set, which the decision names in `destination_set`.

## Candidate eligibility
In every gateway mode, a candidate must be approved, enabled, healthy and reachable, have a non-empty ID different from `Request.SourceDevice` (ROUTING-AND-EGRESS §9), have an explicit source-to-gateway grant, and explicitly allow the destination tag. Optional maximum RTT/loss thresholds apply. Invalid telemetry (NaN, infinity, negative values or percentages outside 0–100) is excluded. Ranking: latency, loss, load, stable ID.

Gateway IDs must be unique in `Candidates`. A gateway listed twice is `ErrInvalidRequest`, because matching by ID (the current gateway, the source device, the configured order) would be ambiguous.

`*` is never a destination. A `*` entry in an allowlist matches nothing, not even a destination tag of `*`, and a `*` destination tag is `ErrInvalidRequest` in every gateway mode (DIRECT never looks at the tag): a gateway must list the tags it is authorized for, and no request can ask for any destination, not even through FAIL_OPEN. Only the ASCII `*` has this meaning; lookalikes are ordinary tags.

A destination tag is the ID of a destination set, and it compares exactly: case-sensitive and without trimming, on the side of the gateway and on the side of the request. Two sets that differ only in case are two sets, and the policy compiler compares the same IDs exactly when it validates a rule, so the selector never selects, for a rule's set, a gateway the compiler refused. A destination tag with surrounding whitespace is `ErrInvalidRequest` in every gateway mode.

A candidate also needs a current measurement: `MeasuredAt` must be set and fall in `[Now - MaxMeasurementAge, Now]`, inclusive (`MaxMeasurementAge` defaults to 60 s). There is no future-clock tolerance. The caller must supply a reliable `Now` and use the same time basis for measurements. A missing, stale or future-dated measurement excludes the gateway from ranking, failover and dwell in every gateway mode. Set `MaxMeasurementAge` to several probe intervals; if no eligible gateway remains, the failure behavior below applies.

## Stability
ROUTING-AND-EGRESS §7 requires hysteresis and minimum dwell and fixes no numbers; the defaults below are the V1 values. `Select` is stateless, so the caller passes its previous decision back in: `CurrentGateway` is the gateway in use and `CurrentSince` when it was selected; both are empty when there is none. The caller records the `Now` of every decision that changes the gateway and passes it back as `CurrentSince`. A different gateway is chosen only under these rules, applied in order:

- the current gateway is not eligible: switch at once, and the reason starts with `current gateway <id> is no longer eligible`;
- otherwise, inside `MinDwell` (default 30 s) since the current gateway was selected it is kept, and the reason starts with `minimum dwell`;
- otherwise, in AUTOMATIC and POLICY the best challenger's latency must be lower than the current gateway's by at least `SwitchMinGainMS` (default 20 ms) and at least `SwitchMinGainRatio` (default 20 %) of the current latency. Both margins are required; failing that the current gateway is kept and the reason starts with `hysteresis`. FIXED compares nothing: the configured order decides once the dwell has passed.

Hysteresis compares latency only. A challenger that wins on the loss or load tie-break alone never displaces the current gateway; set `MaxLossPercent` to evict a lossy one. The consecutive-failure threshold of §7 belongs to the health checker that sets `Healthy`.

A zero threshold selects its default. Negative, NaN or infinite thresholds, a ratio above 1, a current gateway without a selection time, a selection time without a current gateway and a selection time after `Now` are `ErrInvalidRequest`. A selection time after `Now` is rejected because the dwell would otherwise hold the gateway until the clock caught up.

## Failure behavior
Default is FAIL_CLOSED. In IPv4 gateway modes, no eligible gateway yields `ErrNoEligibleGateway` unless both FAIL_OPEN and `DirectAllowed` are set, in which case the result is DIRECT. IPv4 in DIRECT mode requires `DirectAllowed`, independently of `FailureMode`.

For IPv6, every request, including DIRECT mode, must specify `IPv6Mode`:

- BLOCK returns `ErrIPv6Blocked`.
- TUNNEL can only select an eligible IPv6-capable gateway. In DIRECT mode it returns `ErrIPv6Blocked`; in a valid gateway-mode request with no eligible gateway it returns `ErrNoEligibleGateway`, even with FAIL_OPEN and `DirectAllowed`.
- DIRECT returns a direct path only with `DirectAllowed`; otherwise it returns `ErrIPv6Blocked`.
- An unset or unknown IPv6 mode returns `ErrInvalidRequest`.

## Request validation
FIXED, AUTOMATIC and POLICY require a destination tag, a source device and a clock (`Now`); DIRECT requires none of them. Checks run in this order and the first failure is returned:

1. Unknown failure mode, invalid quality or stability threshold, unknown mode.
2. In gateway modes: blank or `*` destination tag, missing source device or clock, current gateway and selection time not given together, selection time after `Now`.
3. For IPv6, apply the outcomes above. Only TUNNEL in a gateway mode proceeds to gateway selection. For IPv4 in DIRECT mode, apply the direct permission check and return.
4. A gateway listed twice in `Candidates`.
5. FIXED only: no primary, a configured gateway that is the source device, names no candidate or is configured twice.

Steps 1, 2, 4 and 5 return `ErrInvalidRequest` on invalid input.

## Limitations
Measurements are input, not collected here. This does not guarantee destination reachability after selection, migrate established connections (new flows use the new egress), detect loops beyond self-egress (A→B→A needs the peer's own egress configuration), enforce gateway ACL or install OS routes. These remain integration gates.

## Tests
Tests cover ranking and tie-breaks, FIXED primary/backup and removal from the configured set during dwell, exact source-to-gateway grants and revocation during dwell, self-egress and destination allowlists, measurement age boundaries and future timestamps, and zero switches after initial selection under 0.1 ms of latency jitter. They also cover request validation, IPv4 fail-open permission, and IPv6 BLOCK/TUNNEL/DIRECT, including an evaluated policy action with FAIL_OPEN and TUNNEL. The inventory package adds the wiring from its side: with `Authorizations()` and candidates from `GatewayCandidate`, a device reaches only the gateways it is granted, that are enabled, and that accept the destination set. The tests use in-memory data and do not send traffic.
