# MRSN Egress Selector — Initial Implementation Contract

## Purpose
Select an already-authorized egress candidate from supplied health measurements. This pure decision component does not probe networks, install routes, configure WireGuard, proxy traffic or grant authorization. The caller supplies the clock (`Request.Now`); the package never reads the system clock, so the same request always yields the same decision.

## Modes
- DIRECT: explicit local direct route.
- FIXED: configured primary, then ordered configured backups, among eligible candidates. Every configured ID must name a candidate, be configured once and not be the source device; otherwise the request is invalid. A device configured as its own gateway is a loop by construction, so it is an error and not a reason to fail over to a backup. A backup is selected over the primary only while the primary is ineligible, or until the minimum dwell has passed after the primary becomes eligible again. The decision reason says which.
- AUTOMATIC: lowest measured latency among eligible candidates.
- POLICY: caller supplies candidates already filtered by destination policy; same deterministic ranking as AUTOMATIC.

`Candidates` must contain every configured gateway in its current state. Eligibility is decided here, not by the caller. `Candidate.ID`, `SourceDevice`, `PrimaryGateway`, `BackupGateways` and `CurrentGateway` are all the same identifier and are compared exactly, so the caller must pass them in one canonical form. `Approved` is a property of the gateway alone: which source may use which gateway (DATA-MODEL `egress_candidates`) is not checked here, so the caller must list only the gateways this source device is authorized to use.

## Candidate eligibility
The same rules apply in every gateway mode. Candidate must be approved, enabled, healthy, reachable, have a non-empty ID, differ from `Request.SourceDevice` (a device never egresses through itself, ROUTING-AND-EGRESS §9) and explicitly allow the destination tag. Optional maximum RTT/loss thresholds apply. Invalid telemetry (NaN, infinity, negative values or percentages outside 0–100) is excluded. Ranking: latency, loss, load, stable ID.

Gateway IDs must be unique in `Candidates`. A gateway listed twice is `ErrInvalidRequest`, because matching by ID (the current gateway, the source device, the configured order) would be ambiguous.

`*` is never a destination. A `*` entry in an allowlist matches nothing, not even a destination tag of `*`, and a `*` destination tag is `ErrInvalidRequest` in every gateway mode (DIRECT never looks at the tag): a gateway must list the tags it is authorized for, and no request can ask for any destination, not even through FAIL_OPEN. Only the ASCII `*` has this meaning; lookalikes are ordinary tags.

A candidate also needs a current measurement: `MeasuredAt` must be set and no older than `MaxMeasurementAge` (default 60 s). A missing or stale measurement leaves the gateway's state unknown, so the gateway is excluded instead of being ranked, kept or failed over to. This is what stops a never-measured candidate (latency 0) from winning. A measurement dated after `Now` is current, so a prober whose clock runs ahead cannot fail egress closed.

FIXED applies the freshness rule too: its eligibility decision (health, reachability, latency/loss thresholds) comes from the same measurement as the ranking, and a snapshot too old to rank by is too old to keep a primary with. Consequence: when no candidate has a current measurement, for example while the prober is down, every mode ends in FAIL_CLOSED, or in DIRECT under explicit FAIL_OPEN. Set `MaxMeasurementAge` to several probe intervals.

## Stability
ROUTING-AND-EGRESS §7 requires hysteresis and minimum dwell and fixes no numbers; the defaults below are the V1 values. `Select` is stateless, so the caller passes its previous decision back in: `CurrentGateway` is the gateway in use and `CurrentSince` when it was selected; both are empty when there is none. The caller records the `Now` of every decision that changes the gateway and passes it back as `CurrentSince`. A different gateway is chosen only under these rules, applied in order:

- the current gateway is not eligible: switch at once, and the reason starts with `current gateway <id> is no longer eligible`;
- otherwise, inside `MinDwell` (default 30 s) since the current gateway was selected it is kept, and the reason starts with `minimum dwell`;
- otherwise, in AUTOMATIC and POLICY the best challenger's latency must be lower than the current gateway's by at least `SwitchMinGainMS` (default 20 ms) and at least `SwitchMinGainRatio` (default 20 %) of the current latency. Both margins are required; failing that the current gateway is kept and the reason starts with `hysteresis`. FIXED compares nothing: the configured order decides once the dwell has passed.

Hysteresis compares latency only. A challenger that wins on the loss or load tie-break alone never displaces the current gateway; set `MaxLossPercent` to evict a lossy one. The consecutive-failure threshold of §7 belongs to the health checker that sets `Healthy`.

A zero threshold selects its default. Negative, NaN or infinite thresholds, a ratio above 1, a current gateway without a selection time, a selection time without a current gateway and a selection time after `Now` are `ErrInvalidRequest`. A selection time after `Now` is rejected because the dwell would otherwise hold the gateway until the clock caught up.

## Failure behavior
Default is FAIL_CLOSED. FAIL_OPEN returns DIRECT only if DirectAllowed is explicitly true. A blocked IPv6 rule cannot be overridden by fail-open. IPv6 rules must explicitly choose BLOCK, TUNNEL or DIRECT. TUNNEL candidates must declare IPv6 support.

## Request validation
FIXED, AUTOMATIC and POLICY require a destination tag, a source device and a clock (`Now`); DIRECT requires none of them. Checks run in this order and the first failure is returned:

1. Unknown failure mode, invalid quality or stability threshold, unknown mode.
2. Blank or `*` destination tag, missing source device or clock, current gateway and selection time not given together, selection time after `Now`.
3. The IPv6 outcome: BLOCK and DIRECT return before any gateway is examined.
4. A gateway listed twice in `Candidates`.
5. FIXED only: no primary, a configured gateway that is the source device, names no candidate or is configured twice.

Steps 1, 2, 4 and 5 return `ErrInvalidRequest`. Step 3 returns `ErrIPv6Blocked` for BLOCK, DIRECT for DIRECT (`ErrIPv6Blocked` without `DirectAllowed`) and `ErrInvalidRequest` for any other IPv6 mode.

## Limitations
Measurements are input, not collected here. This does not guarantee destination reachability after selection, migrate established connections (new flows use the new egress), detect loops beyond self-egress (A→B→A needs the peer's own egress configuration), enforce gateway ACL or install OS routes. These remain integration gates.

## Tests
Automatic latency choice, fixed primary/backup, destination allowlist, fail-closed, explicit fail-open, IPv6 behavior, deterministic tie-break, invalid telemetry and fixed-mode validation. Never-measured and stale candidates, the noise loop that used to switch nine times, hysteresis margins, minimum dwell, immediate replacement of an ineligible current gateway, overridable and invalid stability input, wildcard rejection, misspelled and duplicate configured gateways, self-egress, required source device and clock; a gateway listed twice, the source device configured as its own gateway, a `*` allowlist entry and a `*` destination tag (also under FAIL_OPEN), a selection time after now, and the order the checks run in.
