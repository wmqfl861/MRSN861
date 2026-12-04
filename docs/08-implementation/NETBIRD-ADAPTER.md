# MRSN NetBird Adapter — Implementation Contract

## Purpose and reference version

The adapter uses the documented HTTPS Management API of self-hosted NetBird Community Edition. `mrsn-substrate-doctor` only reads. The adapter does not access NetBird's database, decide who may enroll, or record enrollment state; the future enrollment orchestrator owns those decisions and their durable state.

The contract was checked against NetBird `v0.84.1` ([`c3cbccc`](https://github.com/netbirdio/netbird/tree/c3cbccca7ec0cf3bfc0326f45d33a7684e70a07f)), in particular the [setup-key handlers](https://github.com/netbirdio/netbird/blob/c3cbccca7ec0cf3bfc0326f45d33a7684e70a07f/management/server/http/handlers/setup_keys/setupkeys_handler.go), [key generator](https://github.com/netbirdio/netbird/blob/c3cbccca7ec0cf3bfc0326f45d33a7684e70a07f/management/server/types/setupkey.go), [policy handlers](https://github.com/netbirdio/netbird/blob/c3cbccca7ec0cf3bfc0326f45d33a7684e70a07f/management/server/http/handlers/policies/policies_handler.go), [peer handler](https://github.com/netbirdio/netbird/blob/c3cbccca7ec0cf3bfc0326f45d33a7684e70a07f/management/server/http/handlers/peers/peers_handler.go), [status errors](https://github.com/netbirdio/netbird/blob/c3cbccca7ec0cf3bfc0326f45d33a7684e70a07f/shared/management/status/error.go), and generated API types. No live NetBird instance was contacted.

## HTTP and diagnostics

Requests use `Authorization: Token <PAT>`, with the token trimmed once. The timeout is 15 s unless the injected HTTP client sets a positive timeout, and the response-body limit defaults to 4 MiB. The adapter copies the injected HTTP client before applying its settings. The configured HTTPS URL may carry a reverse-proxy path prefix, but not userinfo, query or fragment. Mutations never follow redirects; neither do doctor reads, setup-key inventory reads or delete verification. Other GETs permit a limited number of same-origin redirects only.

An ID used in a path must match `^[A-Za-z0-9_-]{1,128}$`. Pinned NetBird sends setup-key IDs as strings; the adapter also accepts the bare decimal-integer encoding shown in the API examples. Privileged calls must use a trusted, TLS-verified management origin and the intended account and token. Response validation does not authenticate a proxy's claims or guarantee that its state is current.

HTTP diagnostics report the operation, status where available, and fixed validation messages, not response bodies, raw transport or decoder messages, or URL paths. Config formatting, diagnostic JSON and direct `slog` logging of `Config` expose only the origin and non-secret options. `Client` formatting and direct logging expose only the origin. `SetupKey` formatting and direct `slog` logging are redacted. `SetupKey.Key` and its regular JSON encoding remain available for **deliberate credential delivery**; do not log key JSON, raw fields, or container values sent to a reflective logger. Use `slog` with the key as an attribute value or omit it entirely; reflection and unsupported `fmt` verbs need not invoke the redaction methods.

## Setup-key lifecycle

1. Call `PrepareOneOffSetupKey(logicalName, expiresInSeconds, autoGroups)` with a non-secret enrollment identifier and the approved groups. It snapshots the request and generates an exact wire name containing a logical-name fingerprint and a fresh 128-bit nonce. Store `attempt.Name()` with the account and enrollment request **before** `Client.CreateOneOffSetupKeyAttempt(ctx, attempt)`. This preparation sends no network request. An attempt (including in-process copies) is single-submit; the name is not a server idempotency key.
2. The inventory preflight refuses an already-visible key for the same logical name (`ErrSetupKeyNameInUse`), including a legacy exact name. This is not an atomic uniqueness check. Concurrent preparations have distinct names; the orchestrator must serialize creation for the same enrollment, retain pending attempts, and not blindly start a new POST after an unknown result.
3. A successful `200` must identify the attempt and a deletable key ID, carry the one-time secret, and report the requested group set and an unused, valid, unrevoked, non-ephemeral one-off key with usage limit 1, extra DNS labels disabled, and expiry bounded by the requested lifetime. The relative lifetime is checked against the response's server-side update time, not the client's wall clock. Every error returns a zero `SetupKey`. Listings preserve the pinned `key` wire field, which the server masks.
4. After a failed or unusable POST, compensation gets its own 15 s deadline and may delete only a single valid inventory entry with the **exact** generated name. It does not trust an ID from the failed response or delete by logical name or prefix. A confirmed absence after that deletion ends automatic cleanup. If the match is missing, duplicated, unverifiable, or not confirmed absent after deletion, the result is **unknown**: `errors.Is(err, netbird.ErrSetupKeyCleanup)` and `errors.As` to `*netbird.SetupKeyOutcomeUnknownError` expose `AttemptName()` for exact, read-only inventory reconciliation. A lookup showing no match is not proof the POST did not commit, even after cancellation. Do not replay the attempt; retain it and reconcile later in the intended account.

`Client.CreateOneOffSetupKey` is a convenience wrapper that prepares and submits in one call. It returns the reconciliation name with an unknown result, but cannot preserve that name if the process stops before the call returns. For restart recovery, use the prepared-attempt API and caller-owned durable storage. This adapter does not provide a cross-process reconciler or revoke peers that may have enrolled before the key was removed.

## Deletion

The pinned handlers acknowledge DELETE of a peer, policy or setup key with `200 {}`. Neither that acknowledgment, another 2xx nor a DELETE 404 proves absence by itself. The adapter then reads the exact target with no redirect (`GET /api/peers/{peerId}`, `/api/policies/{policyId}` or `/api/setup-keys/{keyId}`). It reports idempotent success only when that GET returns the pinned target-specific JSON 404 (`code: 404` and the exact lowercased missing-resource message). A generic proxy 404, redirect, denied or invalid read is not confirmation. If the target is still present or verification is inconclusive, the error matches `ErrDeleteUnconfirmed`; the message distinguishes observed presence from unknown. The peer listing is not used as absence evidence because upstream can omit peers. Success means the target was observed absent in the configured account, not that this caller necessarily removed it or that it cannot reappear.

## Doctor

`go run ./cmd/mrsn-substrate-doctor -url https://<management host>` reads `NETBIRD_API_TOKEN` from the environment only. Use an admin or owner token for the intended account. The report is one JSON document on stdout, with only the origin as `base_url`. Exit code 0 means all checks passed; 1 means at least one failed or could not be verified; 2 means a usage or configuration error.

| Check | `pass` | `fail` | `unknown` |
| --- | --- | --- | --- |
| `pinned_server_version` | `management_current_version` is `0.84.1`, optionally prefixed with `v` | a different nonempty value | no usable version response |
| `no_default_policy` | no listed policy is named `Default` | one exists, even if disabled | unusable policy inventory |
| `all_group_unreferenced` | no rule references any group named `All` | a rule references one via `sources`, `destinations`, or a `netbird-ssh` `authorized_groups` map key | unusable policy or group inventory, or no `All` group |
| `no_setup_keys` | the inventory is empty | one or more keys exist, even if expired, exhausted or revoked | unusable key inventory |

A collection must be an HTTP 200 JSON array; `[]` is the empty representation. Null, missing bodies, unusable entries, and policies without rules do not justify a pass. Policy checks require usable rule IDs, known actions and protocols, and interpretable sides: group IDs or a known resource type with an ID. A null group list with a valid resource side is permitted; missing both is inconclusive. SSH authorization values are local usernames, not group IDs. Details omit response-supplied labels and credentials; review the inventory in the trusted NetBird management UI for specifics.

The version comes from `GET /api/instance/version`. The pinned management server may contact `pkgs.netbird.io` and `api.github.com` for release information when serving this read. Doctor reads are separate requests, not an atomic account snapshot.

## Verification and limits

Only inert HTTP fixtures and source inspection were used. Tests cover pinned response shapes, cancellation both before visibility and after storage, exact attempt matching and ambiguous cleanup, scope mismatches, misleading delete acknowledgments and redirects, malformed doctor responses, and diagnostic redaction. The actual TLS/proxy and token permissions, commit/visibility timing, and version response have not been tested on a real substrate. The adapter does not manage group membership, routes, DNS or networks and does not create policies.
