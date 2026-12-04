# MRSN NetBird Adapter — Initial Implementation Contract

## Purpose
Thin HTTPS client for the Management API of self-hosted NetBird Community Edition, plus the health check behind `mrsn substrate doctor`. The package calls documented REST endpoints only. It does not read NetBird's database and does not decide who may enroll: the enrollment orchestrator, which does not exist yet, owns that decision and calls the adapter after approval.

## Reference version
Checked against NetBird tag `v0.84.1` (commit `c3cbccca7ec0cf3bfc0326f45d33a7684e70a07f`, tagged 2026-12-01): the router and handlers under `management/server/http`, the generated API types in `shared/management/http/api/types.gen.go`, and the account code that creates the All group and the Default policy (`AddAllGroup`). No live instance was available; tests replay bodies shaped after those types.

What differs from the earlier structs of this package:

- `SetupKey.id` is a string (an XID such as `chacbco6lnnbn6cg5s90`), not a number.
- `Peer` was missing `groups`. `ipv6` is the right name of the IPv6 field.
- `SetupKey` was missing `state`, `used_times`, `usage_limit`, `auto_groups`, `last_used` and `updated_at`.
- A create answers 200, not 201, and a delete answers 200 with `{}`, not 204.

## Requests
Every request carries `Authorization: Token <PAT>`, has a timeout (15 s unless the injected client sets one), does not follow a redirect to another origin and accepts at most 4 MiB (configurable). The adapter changes a copy of the injected `http.Client`, so the caller's settings stay as they are. The token is trimmed once, when the client is built: the value that was checked is the value that is sent.

An ID that goes into a path must match `^[A-Za-z0-9_-]{1,128}$`. NetBird issues XIDs for peers, groups, setup keys and policies, so real IDs pass. `..`, `/`, `?`, `%` and whitespace are refused before any request is sent, and a valid ID is sent without escaping.

Printing a `Client` or a `Config` with `%v`, `%+v`, `%#v` or `%s` never shows the API token, and a `Config` leaves out credentials that its base URL may carry. Printing a `SetupKey` never shows the plain key: it shows the id, name, type and state. This holds for values, pointers and the elements of a `[]SetupKey`. It does not hold for verbs such as `%d` or `%t`, which skip these methods and print every field; `go vet` reports such a call when its format string is a literal.

## Setup-key lifecycle
`CreateOneOffSetupKey` gives three guarantees:

1. The name is free. NetBird does not keep setup key names unique (its own test data holds three keys named `existingKey`), so the adapter lists the keys first and refuses a name that is in use with `ErrSetupKeyNameInUse`. The orchestrator puts the enrollment request ID into the name, so a name identifies one key.
2. A failed create leaves no usable key. Whatever the failure (server error, unusable response, cancelled request), the adapter lists the keys again and deletes the single key with that name. The rollback runs on its own 15 s deadline, because the caller's context may already be cancelled.
3. The result is honest. On error the returned key is the zero value, and the error says whether the rollback succeeded. `errors.Is(err, ErrSetupKeyCleanup)` is true only when a usable key may still exist: several keys share the name (none is deleted, because either could belong to another enrollment), the lookup failed, or the delete failed. The error then names the key to remove by hand.

Only the create response carries the plain key. `ListSetupKeys` returns masked keys.

## Health check
`Client.CheckHealth` sends four GET requests and changes nothing. `OK` is true only when every check is `pass`. When a policy check fails, delete that policy with `DeletePolicy` or in the dashboard, then run the doctor again.

| Check | `pass` | `fail` | `unknown` |
| --- | --- | --- | --- |
| `pinned_server_version` | `management_current_version` equals `netbird.PinnedVersion` (`0.84.1`), with or without a leading `v` | any other value, including `development` | the endpoint cannot be read or reports no version |
| `no_default_policy` | no policy is named `Default` | one exists, enabled or not | policies cannot be listed |
| `all_group_unreferenced` | no rule of any policy uses a group named `All` as source or destination | one does, enabled or not | groups or policies cannot be listed, or no group is named `All` |
| `no_setup_keys` | no setup key exists | at least one exists, valid or not | setup keys cannot be listed |

Two rules are stricter than the server's own idea of "usable". A disabled policy is one switch away from granting all-to-all, and an expired or revoked setup key cannot enroll but is still something MRSN said it had removed. Relax them only with the threat model in hand.

A missing All group is `unknown`, not `pass`: NetBird refuses to delete or rename that group, so its absence points to the wrong account or token.

The version comes from `GET /api/instance/version`, which docs.netbird.io documents. Before its first answer of each hour the management server asks `pkgs.netbird.io` and `api.github.com` for the latest release (5 s timeout each), so the first call can take a few seconds on a server without Internet access, and it makes the server contact those hosts.

## Doctor command
`go run ./cmd/mrsn-substrate-doctor -url https://<management host>`. The token is read from `NETBIRD_API_TOKEN` only, never from a flag. It must belong to an admin or owner, because NetBird lets only those users list policies; with another token those checks are `unknown`. The report is one JSON document on stdout. Exit code 0 means every check passed, 1 that a check failed or could not be verified, 2 a usage error.

## Limitations
No live NetBird instance was available. To confirm on the Phase 0 lab instance: that the pinned server answers as its source says, that a token created in the dashboard has the permissions the doctor needs, and the behavior of the version endpoint. The adapter does not manage group membership, routes, DNS or networks and does not create policies.

## Tests
Replay tests with v0.84.1-shaped bodies for every operation, including fields the adapter ignores. ID validation for every delete. Rollback after an unusable response, a server error and a cancelled request; a name already in use; a name that cannot be checked; an ambiguous name; a failed delete. The setup key ID as string and as number. Token redaction of a `Client` and a `Config` for a pointer, a value and an embedding struct, and plain-key redaction of a `SetupKey` and of a list of them, under every verb that reaches these methods, with a test that proves the detector notices a type without them. A token surrounded by whitespace. The default timeout and the untouched caller client. The close error of a response body. Each health check in pass, fail and unknown state, the All group on either side of a rule, a second group named All, a missing All group, long failure details and the JSON shape of the report. The command's exit codes, its refusal of a token flag, and that no output contains the token.
