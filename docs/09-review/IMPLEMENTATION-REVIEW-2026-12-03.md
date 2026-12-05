# MRSN Implementation Review — 2026-12-03

## Current status (2026-12-05)
The [independent code review](INDEPENDENT-CODE-REVIEW-2026-12-03.md) identified CR-01 through CR-25. The first repair pass ended at `83e6f2f` on the local branch `fix/code-review-2026-12-04`. Five further read-only Codex reviews each led to fixes; the sixth, of `cd63e12`, recommended merging the local code with no high- or medium-priority blockers outstanding. None of the reviews executed tests, and none covered live integration. See the review sections below for what each pass found and what remains a release gate.

**Merged.** On 2026-12-05 the owner said "合并", answering a report that named what the word would do. [Pull request 2](https://github.com/wmqfl861/MRSN861/pull/2), [3](https://github.com/wmqfl861/MRSN861/pull/3), [4](https://github.com/wmqfl861/MRSN861/pull/4) and [5](https://github.com/wmqfl861/MRSN861/pull/5) were merged in that order into the development branch `feature/route-a-foundation`, each with a merge commit and each pinned to the head that was reviewed and that the hosted checks had run on: `c191866`, `0940e4b`, `e076453` and `12ff0ab`. The merge commits are `ac63f11`, `a899ad3`, `5a5748f` and `db4b210`. The four branches are kept, at the heads they had. The tree of the development branch at `db4b210` is the tree of `12ff0ab`, the head of the fifth. Not merged: [pull request 1](https://github.com/wmqfl861/MRSN861/pull/1), `feature/route-a-foundation` into `main`, a draft opened on 2026-12-03 before any review on this page. It was not reviewed as a pull request and the owner's word did not name it, and `main` holds what it held.

The first development increment after that pass, the fleet inventory, is recorded in its own section below, with the second one, the `mrsn` command and the reconciliation, and the third, the listing of the enrollment store. On 2026-12-05 the owner granted the `workflow` scope to the local credential, without which GitHub had refused the push of these branches, and the branches were pushed as pull requests 2, 3, 4 and 5. They were drafts until the merges, except the second.

The second increment was reviewed five times after that push, rounds 13 to 17. The last recommends merging it, on one condition that only the owner can confirm; it is under "Open for the owner" below. The commits of those rounds were pushed later on 2026-12-05, and the hosted checks ran on them; see the last section.

Before the owner's word there had been a general one. Asked on 2026-12-05 to confirm the condition of review 17, the owner answered "按照你的推荐做", and a question that named the merge went unanswered, so nothing was merged that day until the word "合并" came; the report it answered said that the condition was taken as satisfied on the repository's evidence. The third increment, the listing of the enrollment store, stands on the second and was reviewed twice, rounds 18 and 19; the last recommends merging it.

This section tracks implementation and verification separately. The original review follows below the history line, unchanged.

No privileged networking integration exists, so none was reviewed. No live NetBird instance and no real host were used, and neither nftables nor the Windows firewall was executed. See the verification notes below.

### Development after the review: the fleet inventory (`feature/inventory-layer`)
The increment adds the inventory layer that three contracts above had left to "the inventory layer": [INVENTORY](../08-implementation/INVENTORY.md) is the reviewed record of every device with its region, groups and roles, the egress gateways and their constraints, the grants that say which device may use which gateway, and the destination sets. It gives the policy compiler memberships, destination sets and grants ([POLICY-COMPILER](../08-implementation/POLICY-COMPILER.md)), the egress selector an authorization snapshot and a binding from a policy action to a selector request ([EGRESS-SELECTOR](../08-implementation/EGRESS-SELECTOR.md)), and it refuses a device ID that is listed twice ([ENROLLMENT-STATE-MACHINE](../08-implementation/ENROLLMENT-STATE-MACHINE.md)). It changes nothing on a host and contacts no substrate.

| Commit | Step |
| --- | --- |
| `0a72fb8` | feat(inventory): the declarative fleet inventory; the CLI reads it for `--inventory` |
| `ca6c71e` | feat(policy): memberships; a strict compile completes and checks every context; a conflict between two groups of one device is found at compile time |
| `74e77bb` | feat(policy): destination sets and the `set` matcher |
| `e85f40f` | feat(inventory): egress grants, gateway constraints and destination sets; the authorization snapshot and the gateway candidates for the selector |
| `f9cf880`, `9958b71` | feat(policy): an egress rule needs a device of its scope that is granted its gateway, and a gateway that accepts its set; tests for deny-by-set and scoped defaults |
| `c14f3ea` | docs: the inventory contract and the compiler's use of it |
| `8ab0f40` | fix(egress): destination tags compare exactly (review 7, high) |
| `3c898ab` | fix(policy): a strict compile resolves the context inside `Evaluate` |
| `cbd12c1` | fix(policy): a conflict through a shared device is between two groups only |
| `55121f5` | fix(policy): the gateways of a rule are not devices that can use it |
| `f367753` | fix(examples): every egress rule of the shipped policy matches by a set its gateway accepts; the decision names the set |
| `efdb6ff` | fix(cli): an empty path flag is an error; a document that is not an object is an error |
| `81163e3`, `715655a`, `883b02e` | review 8: tied rules keep the destination set; a set cannot be named `*`; a policy action is bound to a FIXED selector request; a context contains no null |
| `9ca6b50`, `09f7f6a` | review 9: a binding evaluates for the device that uses the request; test assertions made exact |
| `301baae` | review 10: the binding is compiled by the inventory itself, from its private view; the version digest and `Bind` added for review 9 are removed |
| `96e254a`, `f32faf8` | reviews 11 and 12: the binding keeps its own copy of the inventory; the reload test tells a revoked grant from a disabled gateway |

### Codex reviews of the inventory layer
Six read-only reviews, each of the range produced by the one before. Each finding was checked against the code before it was fixed. A fix in code was written as a failing test first, with two exceptions that say so in their commit messages: the two characterization tests of `9958b71` passed as soon as they were written. None of the reviews executed tests.

| Round | Range | Recommendation | Findings | Fixed by |
| --- | --- | --- | --- | --- |
| 7 | `c191866..c14f3ea` | hold | 1 high: the selector compared destination tags case-insensitively, while the inventory distinguishes set IDs exactly, so it could select a gateway the compiler had refused. 3 medium: a strict compile did not check the context itself; a region rule and a group rule with the same ID were reported as a conflict; the gateways of a rule counted as devices that can use it. 3 medium more: the example routed an explicit CIDR that its gateway could not tag; an empty `--inventory` value and a `null` context degraded the CLI silently. 2 low. | `8ab0f40` to `efdb6ff` |
| 8 | `c14f3ea..efdb6ff` | hold | 2 medium: tied rules lost their destination set when the explicit rule sorted first; the FIXED mode that validation assumed was enforced nowhere. 2 medium in the baseline: a set could be named `*` in an inventory built in Go; `null` inside a context. Low: wording, and a test that passed for the wrong reason. | `81163e3`, `715655a`, `883b02e` |
| 9 | `efdb6ff..883b02e` | hold | No high. 2 medium, both in the entry added for round 8: a decision made for one device could be handed to another; a decision kept across a change of the inventory named a set by ID only. Low: documentation scope, test fixtures. | `9ca6b50`, `09f7f6a` |
| 10 | `883b02e..09f7f6a` | hold | No high. 3 medium, all in the version digest added for round 9: it trusted a version string the caller could keep while changing the view; the order of the members of one set and an omitted list written as `[]` changed it. Low: test coverage, wording, the address family of an IPv6 literal. | `301baae` |
| 11 | `09f7f6a..301baae` | hold | No high. 1 medium: a reload that assigned the new inventory over the old object left the binding reading grants and gateway states from the new inventory. Low: wording, two assertions that checked one side. | `96e254a` |
| 12 | `301baae..96e254a` | merge | No high or medium blocker and no regression. 4 low: a test fixture, two comments, and a claim that the original inventory object cannot change. | `f32faf8` |

Decisions made in the increment without asking the owner, reported so that they can be changed:
- The inventory is a file reviewed in Git, the desired state. Nothing reconciles it with the enrollment records yet.
- A destination set carries the owner's compliance reference, and a rule that matches by set needs no second one. A rule with explicit matchers still needs its own.
- An egress rule is usable when at least one device of its scope is granted its gateway; the others cannot select that gateway.
- The primary and the backup of a policy action are a FIXED selection. This is a compatibility change: an inventory in which only the primary gateway itself was granted the backup compiled before and does not now.
- An egress decision that no winning rule names a set for cannot be turned into a selector request: a rule with explicit matchers alone, or a bare `any` rule. The shipped policy therefore matches every egress rule by set, and the permissive mode of the CLI, which has no inventory, cannot read it; the commands say so.

### Verification of the inventory layer (`f32faf8`)
A detached checkout on Windows amd64 with Go 1.26.11 passed `gofmt -l`, `go mod tidy -diff`, `go mod verify`, `go build`, `go vet`, `go test -race -count=1 ./...`, staticcheck, actionlint, both `mrsn-policy-check` commands on `examples/` with the inventory and the region registry, and govulncheck v1.10.0, which found no vulnerability. The same commit built without cgo for windows and for linux/amd64, and its tests passed with Go 1.26.0. The reports of the Codex reviews are not part of the repository; the tables are the record.

Not verified: a live NetBird instance; a host firewall; the reconciliation of the inventory with the enrollment records, which the second increment adds as a check. Hosted CI and Linux: see the last section of this record.

### Development after the review: the `mrsn` command and the reconciliation (`feature/enrollment-reconcile`)
The second increment follows the inventory. The two commands of the repair pass run behind one `mrsn` command; `mrsn-policy-check` and `mrsn-substrate-doctor` stay as wrappers of a few lines, under the names the CI and the runbooks use ([CONTROL-API](../04-interfaces/CONTROL-API.md)). [RECONCILE](../08-implementation/RECONCILE.md) is the check that the inventory, the desired state, agrees with the enrollment records, the evidence of approval: every device the inventory gives roles to has one `ACTIVE` request that approved exactly those roles, and no device with an `ACTIVE` request is missing from the inventory. `mrsn inventory reconcile` reads a store and changes nothing: not the inventory, not the store, not the substrate. The enrollment contract gained the reads a command uses on a store it must not change ([ENROLLMENT-STATE-MACHINE](../08-implementation/ENROLLMENT-STATE-MACHINE.md), "Reading the store").

| Commit | Step |
| --- | --- |
| `b2a38cf`, `540a7db` | the logic of the two commands moves into `internal/policycheck` and `internal/substratedoctor`; `cmd/mrsn` dispatches `policy validate`, `policy evaluate` and `substrate doctor` |
| `4c7ac05`, `77e7869`, `9826621` | `Lister`, a store that lists its requests; `internal/reconcile`; an opener for a database to read |
| `9ede582`, `3b9c5ff` | one loader for the inventory and its region registry; `mrsn inventory reconcile` |
| `a3ee67c`, `f29bd88` | the contracts; the two policy commands under `mrsn` in CI |
| `1e71814`, `0b03645`, `12b1615` | review 13: `ValidRecord`; `Check` compares records and refuses one the lifecycle could not have written; `ReadCurrent` reads one state of a store at the current schema |
| `c979fb8`, `729c2d9` | review 13: the verb is read before the flags, and help is on stdout; the documents say what is read and whose exit code the command reports |
| `a5cde33`, `b37d9d2` | own pass before review 14: the reader takes what the service writes and what `Init` leaves alone; the usage says what exit 2 covers |
| `f1b48b4`, `e25b08b`, `138b6d3`, `b75f794` | review 14: a request that has not ended carries no evidence of an end; the service refuses the zero time; a copy to read is a backup; `List` is the gated read |
| `2c18f64`, `eea2696` | review 14: a read takes no lock to write with; help, the doctor's exit codes, and the roles nothing acts on |
| `4137435`, `db3237b`, `627bd12` | review 15: a request issued at no time, and an activation that drops a stray actor (dropped again in `8b40499`); the read tests do not pass for nothing; when the file alone is the store |
| `8b40499`, `257c22e`, `9ebd8c3` | review 16: a stray actor is held against no live record, and a live record the reader refuses can be ended through the service; the schema is checked and the rows are read in one state; what the file holds while connections are open |
| `98d78dc` | review 17: what the repository can say about databases the reader would refuse |

### Codex reviews of the reconciliation
Five read-only reviews more, each of the range produced by the one before, handled as the six before them. One difference: before the range of review 14 was sent, it was read once more in the main session, and two findings of that pass were fixed first (`a5cde33`, `b37d9d2`). None of the reviews executed tests.

| Round | Range | Recommendation | Findings | Fixed by |
| --- | --- | --- | --- | --- |
| 13 | `0940e4b..f29bd88` | hold | 1 high: `List` read one request at a time, so a store changing under it could report agreement on two requests that were never `ACTIVE` together. 4 medium: an `ACTIVE` row without approval evidence passed, and the test fixture of the command was such a row; a version marker of the current version over an incomplete request table answered with an empty store, and `Check` took a store, so the version gate could be skipped; the read-only guarantee was overstated and the side-file assertion checked the wrong path; the README example ran the command under `go run`, which reports every non-zero exit as 1. 4 low: the marker that says 0; a claim about `Init` on a read-only connection; findings that carried a request ID and the roles a request approved; help that answered an unknown verb; a document that said an ended request holds nothing. | `1e71814` to `729c2d9` |
| 14 | `0b69427..b37d9d2` | hold | No high. 4 medium: a live record that carried the evidence of an end was taken; the service wrote a time the reader refused; "read a copy" did not say how the copy is taken, and a copy of the file alone reports an earlier state; the version gate was the command's only, since `List` read any schema. 5 low: a read that could hold a write lock; help described more widely than it is answered; unquoted identifiers in a refusal and a "latest" that depended on the order of the records; two tests that could pass after a regression; two documents that misled. | `f1b48b4` to `eea2696` |
| 15 | `b37d9d2..eea2696` | hold | No high. 1 medium: a row the migration kept could carry a stray actor into `ACTIVE`, which the reader then refused. 4 low: a request issued at no time; a concurrency test that could pass for nothing; a claim about when the file alone is the store; the doctor example under `go run`. | `4137435` to `627bd12` |
| 16 | `eea2696..627bd12` | hold | No high. 1 medium, on a condition: a store written by the code of the commits before would hold rows the reader refuses, and nothing repaired them. 2 low: two states seen between two reads do not prove a change inside one read; the file may hold some of the log while connections are open. | `8b40499` to `9ebd8c3` |
| 17 | `627bd12..9ebd8c3` | merge, on one condition | No high and no medium blocker. The condition is the owner's to confirm; it is below, under "Open for the owner". 1 medium that holds only where the condition fails: the service does not check a stored request before it takes it on, so such a request can still be activated, and the record it becomes is refused as well. 1 low: the contract said more than the repository can show. | `98d78dc` |

### Verification of the reconciliation (`98d78dc`)
A detached checkout on Windows amd64 with Go 1.26.11 passed `gofmt -l`, `go mod tidy -diff`, `go mod verify`, `go build`, `go vet`, `go test -race -count=1 ./...`, staticcheck, actionlint, both `mrsn-policy-check` commands on `examples/` with the inventory and the region registry, and govulncheck v1.10.0, which found no vulnerability. The same commit built without cgo for windows and for linux/amd64, and its tests passed with Go 1.26.0. Every commit of the fix rounds, from `1e71814` on, was also built, vetted and tested on its own in a clean checkout.

What the tests show that is new in this increment:
- A read of the store is one state of it. One statement reads every row in one read transaction with the checks of the schema; a test changes the store on another connection between the two halves of a read and gets the state the read began in, and it was made to fail by splitting the two halves on purpose before it was trusted. Another reads 200 times against a store that changes the whole time and never gets two requests `ACTIVE` together.
- The reader takes what the service writes. The record of every transition is checked against `ValidRecord`, also one whose stored times run backwards and one the service takes from a row the migration kept.
- The reader refuses what `Init` refuses or would change. For every one of the fifteen databases of one table, `ReadCurrent` and `List` refuse it and `Init` fails on it too, taken read-only; a store `Init` upgraded from each of the four earlier shapes is read.
- A copy of the database file alone, taken while the service runs, reports a state the store no longer has. A copy taken with `VACUUM INTO`, and the file alone once the last connection has closed, report the store's.

Not verified on Windows or anywhere else: a live NetBird instance, a host firewall, a real enrollment service. Linux: the hosted CI ran the whole suite on Ubuntu after the push, the tests of the write-ahead log side files, of the backup, of the read on a write-lock connection and of the concurrent reads among them; see the last section of this record.

### Open for the owner
- **The condition of review 17.** The reader refuses a live record with a time that is not set. The service refuses to write such a record since `e25b08b`, and the migration ends such a row since `4137435`. A store written by the code before those commits could hold one, and nothing repairs it. What the repository shows is that it has no program that runs the enrollment service: across the history of every branch, `cmd/` held only `mrsn`, `mrsn-policy-check` and `mrsn-substrate-doctor`, and outside tests `NewService` is called only by the test support package, which writes temporary files. What it cannot show is whether some program outside it, or an earlier build of this code, ever wrote an enrollment database. **How it was resolved.** The owner was asked to confirm that none exists, answered with a general delegation, and later said "合并" to a report that said the condition was taken as satisfied on the repository's evidence. That is the basis of the merges. Should such a database exist, its live rows are ended through the service and its devices enroll again before the reconciliation is run on it; the way is written in the enrollment contract and tested.
- The two old commands answer `-h` on stdout with exit 0 since `c979fb8`. Nothing in the CI or the runbooks relied on the old behaviour, which was `mrsn-policy-check -h` failing as an unknown command and `mrsn-substrate-doctor -h` exiting with 2.

Decisions made in the increment without asking the owner, reported so that they can be changed:
- The roles have to agree in both directions: a role the inventory gives and the request did not approve is a finding, and so is a role the request approved and the inventory does not give.
- A device with an `ACTIVE` request that the inventory does not list is a finding. A device whose requests all ended is not reported: it has no local `ACTIVE` authorization, and that is no proof that its resources were cleaned up.
- A disagreement is a result, exit 1, and the report is printed. A store that cannot be read completely, or a record the lifecycle could not have written, is an error, exit 2, and never a report; the error names the record on stderr, and a finding carries nothing of a record.
- The reader takes what the service writes and refuses what nobody wrote through the service. Three changes make that true. Every call of the service refuses the zero time it is handed. A request that ends drops a cleanup time it should not have carried, which would have made the cleanup after it return at once. The migration ends a row issued at no time.
- An actor without the time of its transition is held against no live record. It is inert, and the migration keeps it.
- Where nothing may be written next to the database, the copy to read is taken with SQLite's backup. `VACUUM INTO` is the one the tests run; `.backup` is named as the `sqlite3` shell's and was not run here.
- `reconcile.Check` takes a slice of records and cannot see where they came from. That they are every request of one state of a store at the current schema is the caller's to see to; the command hands it what `ReadCurrent` read, and `List` is the same read.
- No step repairs a live record the reader refuses.
- The check compares device IDs and roles. It does not compare the device key, or the region reported at enrollment, and does not read NetBird. It resolves nothing, and the inventory is still edited by hand when a request becomes `ACTIVE`.

### Development after the review: the listing of the enrollment store (`feature/enrollment-list`)
The reconciliation names a record it refuses, and there was no command with which to look at it. The third increment is that command and nothing more: `mrsn enrollment list` prints the requests of an enrollment database as JSON, the oldest first, and changes nothing ([CONTROL-API](../04-interfaces/CONTROL-API.md); [ENROLLMENT-STATE-MACHINE](../08-implementation/ENROLLMENT-STATE-MACHINE.md), "Reading the store"). It was chosen from what the control contract still lists because it needs no deployment and no decision the owner has not made. `approve` and `reject` were left out: they write to the store, and who counts as the actor is a question of trust for the owner to see first.

| Commit | Step |
| --- | --- |
| `459ed0c` | the refusal of a stored record is a type, `InvalidRecord`, with the request, the device and the reason as fields; its text is what it was |
| `84affe0` | one usage error and one read of the store for the commands of mrsn; no change in behaviour |
| `2c7ca38` | `mrsn enrollment list` |
| `bfb129d` | the contracts of the listing |
| `83927d4` | own pass before review 18: `--device` that is passed and blank is a usage error; a list of roles is never null |
| `eb3e2ae`, `f6bda49`, `d45dda4` | review 18: the ID of a refused row is quoted; what would not print is an escape; a time JSON cannot write is printed as text; the listing is rendered an entry at a time; the tests read with a type of their own; the contracts say the record is shown as stored |
| `c8ed0fd`, `da5a9dc`, `adc4601` | review 19: a key of a JSON error path is quoted when it is not a plain identifier; the tests read whole documents and every field of every entry; the wording of `valid`, of the escaping and of the exit codes |

### Codex reviews of the listing
Two read-only reviews, handled as the seventeen before them. Each finding was checked against the code before it was fixed, and each medium was reproduced by a test that failed first.

| Round | Range | Recommendation | Findings | Fixed by |
| --- | --- | --- | --- | --- |
| 18 | `e076453..83927d4` | fix first | No high. 2 medium: the label, the region and the OS are what a device supplied when it asked to enroll, and a DEL, a control of the upper range or a bidirectional override in them reached the terminal as it was, in a listing the owner reads to decide about that device; a record with a time JSON reads and refuses to write, one with an offset of 24 hours, emptied the listing and reported a write failure. 5 low: memory on a large store; the actors described as the transitions reached; a lookup command in the reconciliation contract that lacked its database flag; a leak test that some serializations would pass; tests that could pass without the entry they were about. | `eb3e2ae` to `d45dda4` |
| 19 | `83927d4..d45dda4` | merge | No high and no medium. Lows: a key of a JSON error path written as it was, which a damaged payload could carry to stderr; the promise of the escaping and of reading back written too broadly; `valid` in the shorter documents read as proof of where a record came from; an exit code that left out a listing that cannot be written; tests that could pass for nothing, among them a control character that was looked for and never written. | `c8ed0fd` to `adc4601` |

### Verification of the listing (`adc4601`)
A detached checkout on Windows amd64 with Go 1.26.11 passed `gofmt -l`, `go mod tidy -diff`, `go mod verify`, `go build`, `go vet`, `go test -race -count=1 ./...`, staticcheck, actionlint, both `mrsn-policy-check` commands on `examples/` with the inventory and the region registry, and govulncheck v1.10.0, which found no vulnerability. The same commit built without cgo for windows and for linux/amd64, and its tests passed with Go 1.26.0. Every commit that changes code was also built, vetted and tested on its own in a clean checkout. Linux: see the last section.

What the tests show that is new in this increment:
- The listing is the store in the order of the store. Every entry is compared with an entry the test works out from the record, field for field; the fields are held to the ones the listing promises, and no number is in the document. The token hash and the device key are looked for in hex and in base64.
- A label, a region and an OS with a DEL, a C1 control, a right-to-left override, a right-to-left mark, a no-break space, a zero-width joiner, a soft hyphen, an ESC and a line break are listed without one of them as it is, and read back as stored.
- A record whose approval time is written with an offset of 24 hours is listed, with the time as text, and the six other requests with it.
- A store the listing cannot read is refused in the words the reconciliation refuses it, and the file is left as it was found.

Decisions made in the increment without asking the owner, reported so that they can be changed:
- A listing is a view of the store. A record the reader refuses is printed with the reason and the command exits with 0; whether the store reconciles is for the reconciliation to say.
- The device public key is not printed. The fingerprint is.
- Every character inside a string that would not print, in the sense of `strconv.IsPrint`, is an escape. Text that prints is printed as it is, mixed-direction text and characters that look alike included.
- A time JSON cannot write is printed as text, and the listing goes on.
- The listing is rendered whole before any of it is written.
- Nothing bounds the length of the label, the region or the OS of a request. That is left to the design of the enrollment service, which does not exist yet.
- `mrsn enrollment approve/reject` are not built.

### Where the development stands
Three increments are reviewed and merged into the development branch, `feature/route-a-foundation`. What is left of MRSN, and what each piece waits for:

- **Phase 0 and its G0.** The owner's hosts, a pinned NetBird CE lab and the tests that need them: the region-pair paths, relay over TCP 443, a console recovery drill on a canary, the licensing review. No component has run against a real substrate.
- **The enrollment gate as something that runs.** The domain package and the store are reviewed. No program issues a request or redeems a token, and there is no `approve` or `reject`. It waits on where the service runs, how a device that is not on the overlay yet reaches it, and who the actor is when the owner approves.
- **Health checks and measurements.** The egress selector takes measurements as input, and nothing measures. It waits on the overlay address of each gateway, which the inventory does not hold.
- **The fail-closed proxy, the audit collector, `policy plan/apply` and the executor of the firewall planner.** None is started. They are M2, M3 and M4, and the executor needs a host with a recovery path that was tested.

### Hosted CI after the push (2026-12-05)
GitHub Actions ran the `Go checks` workflow on every branch at the commit it was pushed at. Each run has three jobs, and all of them succeeded: `Test (ubuntu-latest)`, `Test (windows-latest)` and `staticcheck and govulncheck`.

| Branch, commit | Event | Run |
| --- | --- | --- |
| `fix/code-review-2026-12-04`, `c191866` | push | [47496902276](https://github.com/wmqfl861/MRSN861/actions/runs/47496902276) |
| `fix/code-review-2026-12-04`, `c191866` | pull request 2 | [47496991233](https://github.com/wmqfl861/MRSN861/actions/runs/47496991233) |
| `feature/inventory-layer`, `0940e4b` | push | [47496944491](https://github.com/wmqfl861/MRSN861/actions/runs/47496944491) |
| `feature/enrollment-reconcile`, `f29bd88` | push | [47496948817](https://github.com/wmqfl861/MRSN861/actions/runs/47496948817) |
| `feature/enrollment-reconcile`, `f29bd88` | pull request 4 | [47497049456](https://github.com/wmqfl861/MRSN861/actions/runs/47497049456) |
| `feature/enrollment-reconcile`, `6aa2c3a` | push | [47516316878](https://github.com/wmqfl861/MRSN861/actions/runs/47516316878) |
| `feature/enrollment-reconcile`, `6aa2c3a` | pull request 4 | [47516319330](https://github.com/wmqfl861/MRSN861/actions/runs/47516319330) |
| `feature/enrollment-list`, `adc4601` | push | [47532787612](https://github.com/wmqfl861/MRSN861/actions/runs/47532787612) |
| `feature/enrollment-list`, `adc4601` | pull request 5 | [47532846879](https://github.com/wmqfl861/MRSN861/actions/runs/47532846879) |
| `feature/route-a-foundation`, `db4b210` | push, after the four merges | [47533817372](https://github.com/wmqfl861/MRSN861/actions/runs/47533817372) |
| `feature/route-a-foundation`, `db4b210` | pull request 1, after the four merges | [47533823413](https://github.com/wmqfl861/MRSN861/actions/runs/47533823413) |

The two runs at `6aa2c3a` carry the twenty-two commits of rounds 13 to 17 and their fixes. They are the first on Linux of the tests that the second increment added, and they passed under the race detector on Ubuntu as on Windows: what opening a database to read leaves beside it, a copy of the file alone against a copy taken with `VACUUM INTO`, a read that takes no write lock on a connection set to hold it, and the reads against a store that changes under them. The two runs at `adc4601` carry the third increment on top, and passed the same way.

The two runs at `db4b210` are of the development branch after the merges. Their tree is the tree of `12ff0ab`, so they show what the runs before them showed; what they add is that the merge commits broke nothing, on push and as the head of pull request 1. Each of the three merge commits before the last ran as well, and passed.

Pull request 3 had no run of its own while it targeted `fix/code-review-2026-12-04`, because the workflow's `pull_request` trigger matches the target branch against `main` and `feature/**`. Its checks were the ones of the push run on the same commit. Before it was merged it was retargeted to `feature/route-a-foundation`, as the fourth and the fifth were.

What this closes: the format gate, `go vet`, the race tests, the four policy commands, staticcheck and the pinned vulnerability scan now have evidence from GitHub's runners on Ubuntu and on Windows, where every run before this one was on Windows and Linux was only cross-built. What it does not close is unchanged: a live NetBird instance, a host firewall, a real enrollment service, and deployment backup and restore. The reports of the tests are in the runs; this table is the record in the repository.

### First repair pass (`bda2352` to `83e6f2f`)
| Commit | Step | Findings |
| --- | --- | --- |
| `8aa36ff` | style: gofmt all Go sources | CR-15 |
| `b22f70f` | ci: check formatting, pin actions, add Windows and linters | CR-15, CR-24 |
| `61a62b8` | fix(regions): make the registry immutable after load | CR-21 |
| `83b147a` | fix(firewall): split the migration plan per platform | CR-06, CR-22 |
| `37a384d` | fix(egress): require fresh measurements and stabilize selection | CR-11, CR-12, CR-13 |
| `c8277df` | fix(enrollment): require a device-key signature and complete the lifecycle | CR-05, CR-10, CR-16 |
| `130290d` | fix(policy): evaluate scoped defaults and validate destinations and references | CR-01, CR-02, CR-03, CR-07, CR-08, CR-09, CR-17, CR-18, CR-23 |
| `7e0954a` | fix(netbird): make setup-key creation safe and check the substrate | CR-04, CR-14, CR-19, CR-20 |
| `83e6f2f` | docs: current status, strict CI commands, contract and plan wording | CR-25 |

### Follow-up to the first Codex review
These follow-ups are separate from the first-pass results below. They do not establish live integration or production readiness.

| Commit | Follow-up | Local verification |
| --- | --- | --- |
| `e91466c` | Expand workflow triggers; build, test and scan with the same patched Go toolchain. | Go 1.26.11: clean checkout, build, vet, race tests, strict CLI examples, actionlint and pinned vulnerability scan. |
| `17c5422` | Fail closed for IPv6 TUNNEL; restrict FIXED dwell to configured gateways; reject future telemetry and require exact source-to-gateway authorization. | Go 1.26.11: clean checkout, format, build, vet, race tests; scoped staticcheck. |
| `7228946` | Reject IP literals in DNS name inputs and exact DNS rules; share strict JSON decoding between the CLI and region registry; document v1 egress policy migration. | Go 1.26.11: clean checkout, format, build, vet, race tests; scoped staticcheck and strict CLI examples. |
| `24b9a77` | Refuse unsupported/ambiguous firewall paths and overlapping prefixes; require verified managed-object absence and original Windows rule state; enforce the rollback duration on serialization and parsing. | Go 1.26.11: clean checkout, format, build, vet and race tests; scoped staticcheck and Linux/amd64 cross-vet. No firewall was applied. |
| `d6f8e35` | Validate device public keys and stored fingerprints; read committed setup-key bindings before cleanup; block premature activation; transact legacy SQLite upgrades and quarantine unverified historical peers. | Go 1.26.11: format, vet, race tests, staticcheck, tidy/verify and ten repeated SQLite concurrency runs. |
| `1f0d617` | Use exact setup-key attempt identities, report ambiguous outcomes, verify deletion independently, and refuse invalid diagnostic inventory. Redact deliberate logging and transport diagnostics. | Go 1.26.11: scoped format, vet, race tests and staticcheck with local HTTP fixtures; no live NetBird. |

The follow-up does not provide a provisioning orchestrator, a durable journal of external effects, a firewall executor, or a deployed authorization source for the selector. A legacy database backup and manual verification of quarantined peer references are required before relying on a migrated deployment. NetBird integration and firewall changes must still be validated against the pinned substrate and disposable canaries before release.

### Second Codex review (`aaf98ac`)
Codex performed a read-only source review of the seven follow-up commits. It recommended holding the merge: imported enrollment state and cleanup evidence required more validation, and NetBird's create and diagnostic decisions needed independent identity and unambiguous inventory checks. The review did not execute tests or validate hosted CI, NetBird or firewall behavior. The separate Windows snapshot verification of `aaf98ac` passed build, vet, race tests, staticcheck, actionlint and policy examples on Go 1.26.11, with no advisories reported by the pinned govulncheck. Passing those checks did not close the findings.

| Commit | Follow-up to the second review |
| --- | --- |
| `0b5c1f9` | Retire the automatic formatter with repository write access; distinguish compiler and backup requirements from release evidence. |
| `712f76b`, `8784b22` | Allow extension fields in shared JSON response decoding while rejecting ambiguous keys; the key scan does not coerce unrelated numbers. |
| `bb3fa66` | Confirm setup-key identity against an independent inventory read, reject ambiguous response JSON, and reconcile policy group references against the group inventory. |
| `2aa11b0` | Require prime-order public keys, validate approval and binding evidence on upgrade to enrollment schema v2, archive historical payloads, and disregard unverified cleanup completion. |
| `bc046b5` | Refuse nonliteral Windows interface aliases and ambiguous serialized firewall plans; generated plans remain non-executable. |

### Third Codex review (`5af0c86`)
Codex's read-only source review recommended holding the merge because historical database references could reach automatic cleanup and because NetBird compensation could substitute an ID after it had corroborated the original. The separate local verification of `5af0c86` passed; it was not evidence of remote behavior or a resolution of the review findings.

| Commit | Follow-up to the third review |
| --- | --- |
| `ae98313` | Keep the corroborated setup-key ID through compensation and require exact response fields for confirmed absence. |
| `e48de48` | Upgrade enrollment storage to v3. Quarantine existing substrate references, enforce the issuance TTL on retained local records, and verify the version marker in the migration transaction. |
| `6364b3c` | Use a case-folded set for duplicate-key checks, bound container nesting to 64, and build diagnosis paths only when needed. |

Before upgrading a deployment, stop older writers and back up the database. Owners must reconcile quarantined resource records against independently verified data. Real NetBird integration and live firewall changes and rollback remain release gates; the local planner does not apply changes.

### Fourth and fifth Codex reviews (`212adac`, `b94f88b`)
Each read-only review found two remaining medium-priority blockers, which were fixed before the next pass: a request-table rebuild could drop a connection-local TEMP trigger, the trigger check ran after the audit table was created, a trailing JSON value was decoded before being rejected, and non-JSON whitespace after a value was accepted.

| Commit | Follow-up |
| --- | --- |
| `16310f0`, `b94f88b` | Refuse TEMP triggers on the request table; reject trailing JSON values from the remaining bytes. |
| `a0f1372`, `cd63e12` | Accept only the four JSON whitespace characters after a value; check request-table triggers before creating any table. |

### Sixth Codex review (`cd63e12`)
Codex recommended merging `cd63e12`: its read-only source review found no high- or medium-priority blockers and no regression in previously closed items. The review did not execute tests. A separate clean-checkout verification of `cd63e12` on Windows passed gofmt, module verification, build, vet, race tests, staticcheck, actionlint, the strict policy examples and the pinned govulncheck on Go 1.26.11, plus compatibility tests on Go 1.26.0 and cgo-free builds for Windows and Linux/amd64. At the time of that review hosted CI had not run on the branch and Linux was only cross-built; both have run since, see Hosted CI after the push. This recommendation covers the code only. Real NetBird integration, live firewall changes and rollback, the external provisioning orchestrator, and deployment backup and restore remain unverified release gates.

### First-pass implementation notes
The entries below describe `83e6f2f` unless they cite a later commit. They are not a substitute for the follow-up review.

### Policy compiler
| ID | First-pass state | Changed by |
| --- | --- | --- |
| R-01 | Holds. The compiler and the CLI do not call NetBird, modify routes, change firewall rules or forward traffic. | — |
| R-02 | Fixed. `Evaluate` follows ROUTING-AND-EGRESS §4 in layers: a matching deny is a veto; destination rules are chosen by scope, then specificity; a bare `any` rule is the default egress of the narrowest scope that has one; then the policy default. An `any` rule with a protocol or port predicate is a destination rule. An IPv4-mapped address hits the same rules as the IPv4 address. The four blueprint vectors are table-driven tests. | `130290d` (CR-01, CR-02) |
| R-03 | Fixed for the static input, not wired to runtime roles. An egress action names an approved gateway and may name an approved backup. With an inventory the approved gateways come from the inventory alone. Runtime role approval is not a source yet: the inventory file stands in for the EGRESS role granted at enrollment. | `130290d` (CR-08, CR-09) |
| R-04 | Fixed. The destination is validated once at the entry of `Evaluate`, so an invalid domain is an error whichever rules are in scope and an empty destination is an error. A policy with a protocol or port predicate requires both from the caller. The CLI rejects duplicate JSON keys, also when they differ only by case. | `130290d` (CR-03, CR-17) |
| R-05 | Partly fixed. Two allow rules of one scope that select different actions for the same destinations are rejected at compile time. Rules of two different groups still conflict only for a device in both groups; the inventory records no memberships, so that conflict stays an evaluation-time error. | `130290d` (CR-07) |
| R-06 | Unchanged: NOT IMPLEMENTED. The caller supplies the hostname. | — |
| R-07 | Unchanged in principle: the sample policy uses default direct, and production policies must use default deny or catch-all rules where traffic must not leak direct. An egress action now carries `failure_mode` (FAIL_CLOSED unless FAIL_OPEN is written) and `ipv6_mode` (BLOCK unless written). | `130290d` (CR-09) |
| R-08 | Unchanged: NOT IMPLEMENTED in the compiler, which has no gateway topology graph. The egress selector rejects self-egress and a source device configured as its own gateway. | `37a384d` (CR-13) |
| R-09 | Unchanged: NOT IMPLEMENTED; nothing is installed. An egress action declares `ipv6_mode` and the selector applies it. | `130290d` (CR-09) |
| R-10 | A REST adapter exists, see N-01 to N-05. The compiler still does not call it. | `7e0954a` |

Also from the independent review: `CompileWithInventory` rejects a rule scoped to an ID that no inventory knows, and region scopes name region codes (CR-08). Every egress rule needs `compliance_ref`, the owner's record that confirms the destination (CR-18). A suffix of one label, such as `*.com`, is rejected (CR-23). Without an inventory `Compile` stays permissive, and the CLI says so on stderr.

### Enrollment
| ID | First-pass state | Changed by |
| --- | --- | --- |
| E-01 | Holds. | — |
| E-02 | Fixed. The independent review (CR-05) showed that the token plus the public key was enough to consume a request. `Consume` now needs an Ed25519 signature by the key of the request over `ConsumeMessage(requestID, token)`. The request stores the key itself and keeps the SHA-256 fingerprint for approval. Remaining: the signed message is the same for every attempt, so a captured (token, signature) pair can be replayed until the first successful redemption. | `c8277df` (CR-05) |
| E-03 | Holds. | — |
| E-04 | Concurrent `Consume` calls cannot both redeem the same token. The SQLite test with a busy timeout requires exactly one winner; under contention without the timeout, zero winners is also allowed and the request remains APPROVED for retry. | `c8277df` (CR-16) |
| E-05 | Partly done. SQLiteStore is tested on a real file with the pinned driver, including persistence across close and reopen. Encrypted backup and a restart recovery procedure are still required. | `c8277df` (CR-16) |
| E-06 | NOT IMPLEMENTED. The domain package has the seams: `SetSetupKey`, which is atomic, `MarkActive`, and a `Cleaner` hook that runs when a request is REJECTED, EXPIRED or REVOKED. | `c8277df` (CR-10) |
| E-07 | Partly fixed. EXPIRED is a state. `Expire` moves a PENDING or APPROVED request past its deadline, and `Approve` and `Consume` do the same before returning `ErrExpired`. PROVISIONING and ACTIVE have no deadline and there is no background sweep. | `c8277df` (CR-10) |
| E-08 | Implemented and driver-backed. The pinned driver is `modernc.org/sqlite` v1.64.0, the first third-party dependency of the project (owner decision of 2026-12-04). `OpenSQLite` opens the database with a busy timeout and WAL. | `c8277df` (CR-16) |
| E-09 | Fixed in part. A swap updates only status and payload. The token hash, the expiry and the setup-key binding live in columns that only `Create` and `BindSetupKey` write. Still open: schema versioning beyond the one column that `Init` adds, context-aware store methods and query timeouts, backup settings. | `c8277df` (CR-10, CR-16) |

Also from the independent review (CR-10): states are PENDING, APPROVED, PROVISIONING and ACTIVE, plus REJECTED, EXPIRED and REVOKED. Who approved, rejected or revoked is recorded. The peer is recorded from what MRSN observes, never from the device. The device ID is bound at `Issue`.

### NetBird adapter
| ID | First-pass state | Changed by |
| --- | --- | --- |
| N-01 | An injected HTTP client with a zero timeout gets 15 s. Common Go formatting verbs redact credentials; Codex found separate exposure paths in HTTP error bodies and structured logging. | `7e0954a` (CR-20) |
| N-02 | The setup-key ID now accepts the documented string representation and numeric compatibility form. The first pass attempted best-effort cleanup by name; Codex found it did not establish ownership or prove an ambiguous create did not commit. | `7e0954a` (CR-04) |
| N-03 | Holds. | — |
| N-04 | NOT VERIFIED. Paths and JSON field names were checked against the NetBird source at tag v0.84.1 (commit `c3cbccc`). Nothing ran against a live instance. | `7e0954a` (CR-20) |
| N-05 | Partly changed. Added: policy list and delete, and the read-only health check behind `mrsn substrate doctor` (pinned server version, no policy named Default, no rule referencing the All group, no setup key). Still missing: peer and group membership updates, networks and resources, route management, capability detection. No service invokes the client. | `7e0954a` (CR-14, CR-19) |

### Egress selector
Fixed in `37a384d`: a candidate needs a measurement no older than `MaxMeasurementAge`, in every mode (CR-11). The caller passes the current gateway back in; it is kept for at least 30 s and unless a challenger is 20 ms and 20 percent faster, and an ineligible current gateway is replaced at once (CR-12). A wildcard allowlist entry matches nothing, every configured gateway must name a candidate and must not be the source device (CR-13).
Unchanged: measurements are input, and destination probes, OS route application, gateway ACL enforcement and A→B→A loop detection are not implemented.

### Firewall planner
F-01: rewritten in `83b147a` (CR-06). Linux adds one MRSN-owned nftables table and touches nothing else; rollback deletes the table. Windows adds one allow rule per port scoped to the overlay and disables exactly the inventoried public rules. Plan only; `ApplyEnabled` is false.
F-02: holds by design, with one exception that ARCHITECTURE §9 now states: on Windows the plan disables rules MRSN does not own. Verifications are records with time, operator and evidence, valid for 24 hours before the required `Options.Now` (CR-22).

### Region registry
G-01 and G-02 hold. G-03 is superseded: there is no runtime `Add`, and a registry cannot change after construction (CR-21, `61a62b8`). `configs/regions.json` is loaded by the policy CLI.

### Build and CI (CR-15, CR-24)
The formatting gate rejects unformatted files instead of rewriting the working tree. In `e91466c`, the workflow was extended to pushes to `main`, `feature/**` and `fix/**`, and pull requests targeting `main` or `feature/**`. Actions are pinned to commit SHAs. CI pins Go 1.26.11 across the Ubuntu/Windows test matrix and the lint job; `go.mod` retains the 1.26.0 minimum. The lint job runs staticcheck and govulncheck v1.10.0 without switching the Go toolchain. A fresh Windows checkout of `e91466c` passed the local format check, build, vet, race tests, strict policy examples, actionlint and the pinned vulnerability scan. Hosted CI has not run on this branch.

### Phase 0
G0 remains PENDING. No real host, provider console or cross-region link was tested in any of this work.

### First-pass verification (`83e6f2f`)
On Windows amd64, the first pass ran `go vet ./...`, `go test -race -count=1 ./...` and the strict policy examples with Go 1.27.4 and 1.26.0. The local format check, staticcheck, module checks and actionlint also passed. This records those runs, not the result of the follow-up branch or GitHub Actions. A later scan with Go 1.26.0 reported standard-library advisories; the pinned scanner found none in a local scan with Go 1.26.11 before the follow-up module changes.
- Statement coverage: policy 98.4%, firewall 100%, netbird 93.8%, policy CLI 93.5%, enrollment 92.8%, egress 91.3%, substrate doctor 89.3%, regions 88.9%.
- The independent reviewer's original repro tests, run against the fixed code. For the policy engine their egress rules were given the `compliance_ref` the engine now requires; then vector 1, the IPv4-mapped address, the empty destination, the malformed domain and the static conflict pass the reviewer's own assertions. For NetBird the string setup-key ID and the token in `%+v` pass. Three policy tests fail by decision: a zoned address and a destination without protocol or port are errors rather than deny, and `Compile` without an inventory stays permissive. One NetBird test fails because an ID with a space or `..` is now rejected instead of escaped, which is the fix the reviewer proposed.
- Each commit was checked out alone, built, vetted and tested.

Not verified in the first pass: a live NetBird instance; nftables and the Windows firewall (the TCP-only ruleset matched the historical fixture); execution on Linux; hosted CI on this branch.

---

Everything below is the review as it was written on 2026-12-03. It is kept unchanged as history.

# MRSN Implementation Review — 2026-12-03

## Review status
**Internal second-pass review: completed. Independent third-party code review: pending.** This review is not represented as an external/subagent review. No privileged networking integration was reviewed because none has been implemented.

Reviewed commit: 1b23bf2fa70ec941bc0b2d2efe48a141dd2b43ed

## Scope
- Go policy model/compiler/evaluator
- CLI JSON input and output
- Unit tests and sample policy
- GitHub Actions workflow
- Route A architecture/requirements/plan consistency

## Verification evidence
GitHub Actions run for the reviewed commit:
https://github.com/wmqfl861/MRSN861/actions/runs/47107912993

Observed result: SUCCESS.
Steps passed:
- gofmt
- go vet ./...
- go test -race ./...
- sample policy validation

The same implementation was also exercised locally with go test, go vet, policy validation and sample evaluation.

## Findings

### R-01 — No privileged network mutation
**Status: PASS / intentional boundary.** The compiler and CLI do not call NetBird, modify routes, change firewall rules or forward traffic. This is appropriate for the first increment.

### R-02 — Deterministic precedence
**Status: PASS for implemented semantics.** Global matching deny is a veto. Ordinary scope order is device > group > region > global; within scope, exact domain > suffix > longest CIDR > any. Equal-rank/equal-specificity conflicting actions return an error. Tests cover device-vs-region, global deny, conflicts, wildcard apex behavior and longest-prefix selection.

### R-03 — Gateway allowlist
**Status: PASS for static policy input.** Egress actions must reference an approved gateway; default egress is rejected. Runtime role approval and source-to-gateway authorization are not yet integrated and remain future adapter requirements.

### R-04 — Malformed JSON/domain handling
**Status: IMPROVED.** CLI uses strict JSON decoding and rejects unknown fields/trailing JSON values. Invalid destination domains return an evaluation error when a domain rule is evaluated, rather than silently becoming a non-match and falling through to direct.

### R-05 — Group membership conflict
**Status: PARTIAL BY DESIGN.** Multiple matching group rules with equal precedence and different actions are rejected during evaluation. Static policy validation cannot detect this for all devices without a resolved device/group inventory. The future plan/apply stage must evaluate every enrolled device context before publishing a revision.

### R-06 — Domain-routing limits
**Status: NOT IMPLEMENTED.** The caller supplies the hostname. No DNS interception, DoH detection, CDN disambiguation or proxy enforcement exists. Do not use this evaluator as proof that system-wide domain routing is enforced.

### R-07 — Fail-closed defaults
**Status: CONFIGURATION-DEPENDENT.** The sample policy uses default direct. This is only a demonstration. Production policies must explicitly use default deny or catch-all fail-closed rules for sources/destination classes that must not leak direct. A later schema revision should encode destination failure mode and IPv6 behavior explicitly.

### R-08 — Loop detection
**Status: NOT IMPLEMENTED.** The current compiler models a single egress action but does not yet have a gateway topology graph. The adapter/apply stage must reject self-egress, recursive default-route and A-to-B-to-A paths before any route is installed.

### R-09 — IPv6 egress enforcement
**Status: NOT IMPLEMENTED.** The current compiler accepts IP/CIDR selectors but has no per-rule IPv6 action (block/tunnel/direct) and does not install routes. This remains a P0 requirement before any production egress deployment.

### R-10 — NetBird integration
**Status: NOT IMPLEMENTED.** No NetBird API adapter, setup-key workflow, peer revocation integration or capability detection exists. No direct writes to NetBird internal storage are allowed.

## Release recommendation
The policy compiler foundation is suitable for continued non-privileged development after the successful CI run. It is **not production-ready for route application**. Before enabling apply:
1. Add device/group inventory-aware whole-fleet conflict validation.
2. Add explicit failure-mode and IPv6 action fields.
3. Add gateway topology and loop checks.
4. Add signed policy revision and rollback.
5. Add NetBird adapter contract tests against the pinned Community Edition.
6. Add integration and negative tests on actual hosts.
7. Obtain independent third-party review of policy, adapter and firewall code.

## Phase 0 status
**G0 remains PENDING.** Official NetBird documentation review is not a substitute for actual host testing. Cross-region connectivity, legal/provider approval, host inventory and per-host recovery evidence have not been supplied or tested in this work session. No production firewall lockdown or cross-border route deployment has been performed.


---

# Addendum — Enrollment state machine review

Reviewed implementation commit: `881d7e46d0beb4a472ad04a59fd8ad4ee473a501`

## Scope
- `internal/enrollment` request lifecycle
- one-time token handling
- public-key fingerprint binding
- Store compare-and-swap contract
- race and negative tests

## Findings

### E-01 — One-time token storage
**PASS.** A 256-bit random token is returned to the issuer once. Only its SHA-256 hash is retained in the request. The hash field is excluded from JSON serialization.

### E-02 — Device key binding
**PASS after hardening.** Approval requires exact fingerprint confirmation. Token consumption also re-hashes the public key presented by the joining device and compares it to the approved fingerprint. A stolen token alone cannot bind a different public key through this service API.

### E-03 — Role escalation
**PASS for request validation.** PEER is mandatory. Only PEER, RELAY, EGRESS and ROUTING_PEER are accepted. Additional roles are requests only; this package does not grant substrate privileges. Production approval UI must show and explicitly approve each privileged role.

### E-04 — Single-use race
**PASS for the Store contract and MemoryStore.** Consumption uses compare-and-swap from APPROVED to CONSUMED. Concurrent test verifies only one caller succeeds. Production storage must implement this operation transactionally across processes.

### E-05 — Durable persistence
**NOT IMPLEMENTED.** MemoryStore is test/prototype only. A production SQLite-backed Store, migrations, encrypted backup and restart recovery are still required before real enrollment.

### E-06 — NetBird orchestration
**NOT IMPLEMENTED.** No setup-key creation, peer provisioning, group assignment or substrate revocation is performed. Adapter integration must be idempotent and only occur after owner approval. Rejected/expired requests must never provision a peer.

### E-07 — Expiration and cleanup
**PARTIAL.** Expired requests cannot be approved or consumed, but no background cleanup/EXPIRED state transition exists yet. Add bounded retention and cleanup before production.

## Verification
GitHub Actions for commit `881d7e46d0beb4a472ad04a59fd8ad4ee473a501` passed:
- gofmt (existing workflow scope at that commit)
- go vet ./...
- go test -race ./...
- sample policy validation

A later CI workflow update expands gofmt to all Go files; verify that run before treating the newest branch head as green.

## Release recommendation
The enrollment package is suitable as a domain-logic foundation only. It is not production enrollment until a durable Store, API/CLI integration, NetBird adapter, provisioning rollback, audit events and end-to-end enrollment tests are complete.

## Environment update
The owner confirmed current regions (mainland China, Hong Kong, Malaysia, US), Windows 11 Pro, Ubuntu 24 LTS/26 LTS, mainland China dynamic-IP nodes, provider-console availability and a provider-agnostic requirement. Console recovery still requires a per-canary login/rollback drill. Actual network G0 remains pending.


### E-08 — SQLite Store implementation
**Status: CODE PRESENT; DRIVER-BACKED INTEGRATION PENDING.** SQLiteStore uses a caller-supplied database/sql connection, stores the token hash in a separate 32-byte BLOB, excludes it from request JSON, and uses conditional UPDATE on expected status for atomic state transitions. The application must select/pin a maintained SQLite driver and run integration tests for schema migration, restart persistence, CAS races and backup/restore. No driver is bundled at this stage.


### E-09 — SQLiteStore code review
**Status: PASS WITH PRODUCTION GAPS.** A single conditional UPDATE compares the expected state and changes payload/status/token hash atomically. Token hash is stored separately as a 32-byte BLOB and is not exposed in request JSON. The database connection and driver are injected, preserving provider independence.

Remaining work:
- select and pin a maintained SQLite driver in the application;
- add driver-backed integration tests for Init, restart persistence, CAS races and backup/restore;
- add schema versioning/migration rather than relying only on CREATE TABLE IF NOT EXISTS;
- define SQLite journal, synchronous and backup settings for the target deployment;
- add context-aware Store methods and bounded query timeouts before service/API integration.

CI for commit `0138f732e8a2ba8386a8be8778a998379e27b1a7` passed gofmt across all Go files, go vet, race-enabled tests and sample policy validation.

The enrollment implementation remains a domain/storage foundation. It is not yet connected to a running MRSN API or NetBird.


---

# Addendum — NetBird REST client review

Implementation package: `internal/netbird`.

## Scope
- HTTPS origin validation
- Personal Access Token authentication header
- peer/group listing
- group creation
- one-off setup key creation
- setup key and peer deletion
- response size limits and redirect handling

## Findings

### N-01 — Authentication and transport
**PASS for client-side safeguards.** Uses documented `Authorization: Token` authentication, requires HTTPS, limits response body size and rejects cross-origin redirects to avoid forwarding credentials.

### N-02 — One-off setup key
**PASS for request construction.** Creates one-off keys with usage limit 1 and explicit auto-assigned groups. Expiry is bounded to the documented API range. Callers must only invoke after MRSN owner approval; the adapter itself does not implement that orchestration.

### N-03 — Supported API boundary
**PASS by design.** Uses documented REST resources and does not access NetBird internal database tables.

### N-04 — Live compatibility
**NOT VERIFIED.** Tests use httptest TLS fixtures. No live pinned NetBird CE v0.84.1 instance was available. API compatibility, setup-key response shape, permissions and peer deletion behavior require a real self-hosted integration test.

### N-05 — Incomplete adapter
**PARTIAL.** No update peer/group membership, policies, networks/resources, route management, capability detection or idempotent reconciliation yet. No MRSN orchestration service invokes the client.

## Verification
CI for the latest code commit is expected to run gofmt, go vet, race-enabled tests and sample policy validation. This review does not claim a live NetBird integration test or independent third-party audit.


---

# Addendum — Egress selector review

Implementation package: `internal/egress`.

## Findings
- **PASS:** Candidate eligibility requires approved, enabled, healthy, reachable gateway and explicit destination allowlist.
- **PASS:** Fixed mode honors configured primary then ordered backups.
- **PASS:** Automatic/policy mode uses deterministic ranking by latency, loss, load and stable ID.
- **PASS:** Fail-open only selects direct when explicitly permitted.
- **PASS:** IPv6 requires explicit BLOCK/TUNNEL/DIRECT policy; BLOCK cannot be bypassed by fail-open; TUNNEL requires gateway IPv6 capability.
- **PASS:** Invalid telemetry (NaN, infinity, negative values and invalid percentages) is excluded.
- **NOT IMPLEMENTED:** Measurement collection, destination probes, OS route application, gateway ACL enforcement, loop detection and connection migration. This package is a pure selector and is not an operational routing engine.

Independent third-party review remains pending.


Latest CI verification for the egress selector and NetBird client commit `f54dc2ab720997e595efc93f15aafa0593c390bf` passed:
https://github.com/wmqfl861/MRSN861/actions/runs/47114210530

The CI workflow formats all Go files, runs `go vet ./...`, `go test -race ./...` and validates the sample policy. This is automated CI evidence, not an independent third-party review or live-host integration evidence.


### E-10 — Requested roles versus granted roles
**PASS AFTER HARDENING.** Enrollment requests now distinguish `RequestedRoles` from `ApprovedRoles`. The default approval path grants PEER only. Additional privileged roles require explicit `ApproveWithRoles`, must be present in the original request, and PEER remains mandatory. A future NetBird provisioner must map only `ApprovedRoles` to substrate groups. This prevents a device from self-granting EGRESS/RELAY by merely requesting those roles.

CI for the commit containing this change is pending at the time this review note is authored; do not treat this addendum as a passed test until the workflow completes.


---

# Addendum — Privileged role approval and region registry review

## E-10 — Requested roles versus granted roles
**PASS AFTER HARDENING.** Enrollment requests distinguish `RequestedRoles` from `ApprovedRoles`. Default approval grants PEER only. Additional privileged roles require explicit `ApproveWithRoles`, must have been requested, and PEER remains mandatory. A future provisioner must map only `ApprovedRoles` to substrate groups.

## G-01 — Data-driven region registry
**PASS for registry validation and lookup tests.** The `internal/regions` package separates concrete region codes from policy classes. Seed data includes mainland China, Hong Kong, Malaysia and US; future region additions are configuration-driven. Duplicate codes, ambiguous aliases, unknown JSON fields and invalid policy classes are rejected. The registry does not assert connectivity or grant access.

## Verification
CI for role-approval commit `8a4fe9aeea7d793343891e16baf0da1bc8f00efc` passed gofmt, go vet, race-enabled tests and sample policy validation. Region registry CI will be recorded after its commit completes.


### G-02 — Region identity validation hardening
Country codes are now restricted to two uppercase ASCII letters (ISO alpha-2 shape), not merely two arbitrary characters. A negative test covers malformed country codes. This validates syntax only; it does not attempt to maintain a geopolitical country catalogue.


---

# Addendum — Firewall planner and region registry hardening

## F-01 — Firewall migration safety
**PASS for non-mutating plan generation.** Planner requires verified overlay connectivity, tested console recovery, explicit dual-stack overlay CIDRs, management ports and exact existing public firewall rule IDs. It proposes adding MRSN-owned overlay allow rules and disabling only inventoried public management rules. Rollback removes only MRSN-owned rules and re-enables exact pre-existing rules. No commands are generated or executed; ApplyEnabled remains false.

## F-02 — No global firewall mutation
**PASS by design.** The planner does not flush firewall state, change default policies or call provider APIs. Real nftables/Windows executor, systemd/Task Scheduler rollback and UFW/Docker coexistence are not implemented.

## G-03 — Region registry immutability
**PASS after hardening.** Add now copies the caller-provided alias slice, preventing post-registration mutation. Add validates country-code syntax consistently with initial registry loading.


## CI finding and correction — region Add validation
The first CI run for firewall planner commit `78d594253c16a43c8ff3879c8c0074f86d470e51` failed because `Registry.Add` checked only country-code length while `Registry.New` checked the full alpha-2 syntax. The failing negative test exposed the inconsistency. The Add path is now changed to call the same `validCountryCode` validator and stores a defensive copy of alias slices. The failing CI run is retained as evidence; a new CI run on the correction commit is required before claiming green.


## Corrected build verification
Commit `54308ede6d0fa1d71163b33d40bf73cc33373ba5` passed GitHub Actions run:
https://github.com/wmqfl861/MRSN861/actions/runs/47121758165

Passed steps: gofmt all Go files, go vet ./..., go test -race ./..., and sample policy validation. The prior failing run remains in history and the correction is documented above.
