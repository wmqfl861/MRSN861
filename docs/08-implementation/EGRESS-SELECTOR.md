# MRSN Egress Selector — Initial Implementation Contract

## Purpose
Select an already-authorized egress candidate from supplied health measurements. This pure decision component does not probe networks, install routes, configure WireGuard, proxy traffic or grant authorization.

## Modes
- DIRECT: explicit local direct route.
- FIXED: configured primary, then ordered configured backups.
- AUTOMATIC: lowest measured latency among eligible candidates.
- POLICY: caller supplies candidates already filtered by destination policy; same deterministic ranking as AUTOMATIC.

## Candidate eligibility
Candidate must be approved, enabled, healthy, reachable, have a non-empty ID and explicitly allow the destination tag (or wildcard). Optional maximum RTT/loss thresholds apply. Invalid telemetry (NaN, infinity, negative values or percentages outside 0–100) is excluded. Ranking: latency, loss, load, stable ID.

## Failure behavior
Default is FAIL_CLOSED. FAIL_OPEN returns DIRECT only if DirectAllowed is explicitly true. A blocked IPv6 rule cannot be overridden by fail-open. IPv6 rules must explicitly choose BLOCK, TUNNEL or DIRECT. TUNNEL candidates must declare IPv6 support.

## Limitations
Measurements are input, not collected here. This does not guarantee destination reachability after selection, migrate established connections, detect routing loops, enforce gateway ACL or install OS routes. These remain integration gates.

## Tests
Automatic latency choice, fixed primary/backup, destination allowlist, fail-closed, explicit fail-open, IPv6 behavior, deterministic tie-break, invalid telemetry and fixed-mode validation.
