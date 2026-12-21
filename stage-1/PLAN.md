# Plan — Exposure Stage 1

## Scope

DW1. Deliver an HTTP service, a Dockerfile, and RUN.md that implement the complete Stage 1 HTTP contract in `stage-1/`, including health, reset/export/import, callers, releases, advisories, deployments/scans/changes, exposures, plans, summary, and idempotent mutation endpoints. ([Stage 1 scope and delivery: `stage-1.md:8-32`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:8-32), [Stage 1 delivery: `stage-1.md:34-57`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:34-57))

DW2. Implement the exact validation and error precedence, strict unknown-field rejection, day and version/range rules, authorization and ownership, exposure lifecycle, plan policy constraints, idempotency, and restart-safe state transfer. ([Runtime contract](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:59-105), [Callers](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:107-132), [Exposures and plans](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:211-251), [Retries and transfer](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:276-299))

DW3. Start within 60 seconds, serve up to 50 concurrent requests under 1-second request budgets, stay within 2 vCPU/3 GiB, make no outbound runtime network request, and survive an ungraceful container restart. ([Resource limits](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:43-57))

DW4. Run from the Docker image with `-e PORT=<port>` and a port mapping; RUN.md shall contain exact build and start commands that require no manual setup. ([Delivery](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:34-41))

DW5. Add an executable test suite and Run a restart, concurrency, retry, validation-order, exposure, planning, and resource-limit verification before reporting completion. ([Resource limits and state](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:43-57), [Retries](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:276-290))

## Out of scope

- Vulnerability scanning, exploit detection, installation, fleet execution, and notifications. ([Stage 1 scope](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:30-32))
- Any existing-product source, API, documentation, or schema.
- Team UI, authentication UI, non-HTTP clients, and any endpoint not declared in the attached spec.

## Findings

F1. The repository worktree is currently empty, so the implementation has no existing framework or conventions to preserve.
F2. Durable state and completed idempotent refusals must be stored as one committed unit; response-only in-memory caching is insufficient for ungraceful restarts. ([Restart and state transfer](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:56-57), [Retries and state transfer](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:276-299))
F3. A plan is an output and does not change deployed packages. The scanner, represented only by state mutations, reports resulting packages on later state-changing operations. ([Plan semantics](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:245-251))
F4. Team deployment changes require effective-day semantics: maintain change history and derive the latest accepted change not after a requested day, while preserving the reset baseline before the first change. ([Effective changes: `stage-1.md:202-209`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:202-209))
F5. R1: The attached spec bytes settle the caller scheme as `Authorization: Bearer <token>`; it is no longer an implementation assumption.
F6. R2: State transfer needs both format authenticity/integrity validation and two observable fixtures: a genuine export/import round trip and a valid-looking foreign document that is rejected with unchanged state.
F5-MGR. Manager ruling: the scheme is not present in the spec source. Clients shall send the token as a Bearer credential in the Authorization header. This is the manager-selected service contract, not text specified by the source.
F5-R1. The exact caller scheme name is `Bearer`; the credential is the token text. The source is the `Authorization` line at `stage-1.md:110`, which is distinct from the spec's masked display in some transports.

## Decisions

D1 — Settled: Implement a transactional HTTP service and Docker image in `stage-1/`; bind only to `0.0.0.0:$PORT`, with no outbound runtime calls.
D2 — Recommended: Use Python 3 with the standard-library HTTP server and `sqlite3`, because this minimizes dependencies and provides durable transactional storage. The implementer may select another stack if it demonstrates the same restart and concurrency properties.
D3 — Settled: Store state in SQLite on a Docker volume-backed path such as `/data/exposure.sqlite3`, with foreign-key and full-synchronous settings appropriate to crash durability. The request/response must not return until the mutating transaction is committed. ([Disk and crash state](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:54-57))
D4 — Settled: Store immutable response status/body records for idempotency, keyed by `(caller_scope, key, path, canonical_body)`, and check a repeated key before stale-day validation. Caller scope follows the logical feed/scanner/ops/team role; a team token is separately scoped by team. ([Idempotency](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:278-290))
D5 — Settled: Use canonical semantic request bodies for idempotency, requiring exactly the same field set and values rather than JSON object key order or insignificant numeric representation; response records are restored verbatim. ([Strict body and retries: `stage-1.md:84-90`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:84-90), [Retries: `stage-1.md:283-290`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:283-290))
D6 — Recommended: Keep `fix_by`, package/range snapshots, open status, opened day, and closure day for each exposure. Recompute open exposures and weights from stored effective deployment data and advisory state rather than maintaining a second independently mutable truth. ([Exposure lifecycle](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:213-226))
D7 — Recommended: Use the starting policy in §14 as the deterministic plan baseline, and allow any implementation that can prove lower or equal quarter loss on tests; plan upgrades must remain one per deployment/package and close an open exposure. ([Starting policy](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:301-314))
D8-R1 — Settled: The exact Authorization header is `Authorization: Bearer <token>`. This is established by the attached spec bytes and must be asserted literally in authentication/precedence tests; missing or malformed scheme or token is `401 unauthenticated`. The earlier D8 assumed text is superseded and is not a retained decision. ([Caller contract: `stage-1.md:107-111`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:107-111))
D8 — Dropped; superseded by D8-R1. The old assumption is not retained.
D8-R1-b — Settled for R1 cycle 2: scheme name `Bearer`; header consists of the literal field name `Authorization`, a colon, one space, `Bearer`, one space, and the token. The source is the attached `stage-1.md:110` bytes.
D8-MGR — Directed contract: clients shall send the token as a Bearer credential in the Authorization header. This is the manager-selected service contract; the spec source does not specify the scheme. D8-R1-b and earlier D8-R1 wording are to be read only as implementation assertions of this directed contract, not as spec facts.

## Units

U1 — Implement schemas and the shared HTTP gate.
-R1 cycle 2: Authentication tests shall pass only for scheme name `Bearer` plus exactly one space before the token; test wrong scheme, wrong casing, missing scheme, extra separator, missing token, unknown token, and known-but-forbidden token.
-R1 manager clarification: U1 shall assert the directed contract that clients send the token as a Bearer credential in the Authorization header. Test wrong credential form, wrong scheme, missing credential, extra separator, missing token, unknown token, and known-but-forbidden token.
-R1 revision: The implementation and precedence matrix shall use exact `Bearer <token>` authentication, not a generic or alternative scheme.
- What changes: Add strict JSON parsing, unknown-field and type validation, exact status/error envelope helpers, name/id/version/range validators, caller authentication/authorization, path-id checks, idempotency lookup, stale-day precedence, and one transaction boundary for mutations.
- What proves it: A precedence matrix supplies first failures for malformed/extra body fields, unknown/unauthorized paths, stale day versus reuse, refusals, and state errors. Authentication tests cover missing header, wrong scheme/casing, missing token, unknown token, and known-but-forbidden token. Repeated requests return the original status/body without mutation.
- Invariant: No mutating endpoint changes state unless every check ahead of the state change passes, and highest accepted day rises only for a successful 200/201 response.
-References: [`stage-1.md:61-90`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:61-90), [`stage-1.md:276-290`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:276-290).

U2 — Implement reset, persistence, and state transfer.
- What changes: Add reset models and exact reset-body validation; create teams, deployments, tokens, baseline reset state, and empty release/advisory/scan/plan sets. Implement token rotation with team/feed/scanner role scope and old-token invalidation. Add export/import as an exact versioned service envelope containing a canonical state payload and integrity value. Require the matching format marker, exact schema, referential integrity, export nonce/integrity key, and full payload validation before replacing state.
- What proves it: Reset/import invalid cases leave state unchanged; export/import reproduces endpoints and retry behavior; a forced-process restart after each committed response preserves it. R2 fixture 1 exports live state, resets or uses a clean service, imports it, and verifies endpoint results plus every idempotency refusal. R2 fixture 2 builds a valid-looking foreign document with the same top-level shape and plausible state but an invalid/wrong format marker or integrity value; import returns `422`, the foreign payload is not mutated or applied, and export afterward is unchanged.
- Invariant: Reset/import replaces the whole service state atomically, and a successful response record is persisted before the HTTP response is sent.
-References: [`stage-1.md:91-105`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:91-105), [`stage-1.md:122-132`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:122-132), [`stage-1.md:292-299`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:292-299).

U3 — Implement releases and advisories.
- What changes: Add package creation on release, exact package/version validation, already-released refusal, advisory range validation, publication/exploitation state, and ops reads.
- What proves it: Package and version ordering, range boundaries, duplicate advisory/release responses, package-before-release-advisory behavior, exploited flag repeat/refusal, and stale/retry precedence pass.
- Invariant: A release/advisory mutation updates only on accepted 200/201 and exposure state is derived consistently with its effective day.
-References: [`stage-1.md:134-172`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:134-172).

U4 — Implement deployments, scans, changes, and effective state.
- What changes: Add scanner replacement scans, package duplicate and unknown-release refusals, package-sorted reads, team/ops ownership, ops criticality/window changes, and effective criticality/window lookup on a requested day.
- What proves it: Empty scans clear packages; subsequent packages replace rather than merge; package sort is lexical; team cross-ownership is 404; change body strictness and effective-day behavior are tested.
- Invariant: What runs is always the latest successful scan, while no plan or change mutates package state; an existing exposure keeps its fix-by when criticality/windows change.
-References: [`stage-1.md:174-209`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:174-209).

U5 — Implement exposure lifecycle and reads.
- What changes: Reconcile open exposures after every state change that can open or close one: scan, advisory publication/range-bearing state, exploitation, and package-changing plan outcomes. Implement exposure sorting/pagination, team filtering, and summary counts/risk.
- What proves it: Opening and reopening create new exposures; closing removes open state; version/range boundaries open/close correctly; fix-by and exploited/overdue/weight calculations match exact day values.
- Invariant: One `(deployment_id, advisory_id)` open exposure instance exists for the currently holding condition, and its `fix_by` never changes after opening.
-References: [`stage-1.md:211-234`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:211-234), [`stage-1.md:253-274`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:253-274).

U6 — Implement plans and deterministic optimization.
- What changes: Add per-day plan uniqueness and slot validation, released-newer-package selection, window and one-upgrade-per-deployment-package constraints, exposure-closing choices, and starting-policy ranking. Preserve plan-only no-package-mutation behavior.
- What proves it: Slots zero and exhausted/empty candidates produce the required output; windows, old/new package versions, duplicate deployment/package, and close/non-close candidates are covered; quarter-loss comparison verifies the policy or better.
- Invariant: Every emitted upgrade is allowed by §1 rule 3 and no plan stores a package as deployed; fewer than slots upgrades occurs only when no further exposure-closing upgrade remains.
-References: [`stage-1.md:20-28`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:20-28), [`stage-1.md:236-251`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:236-251), [`stage-1.md:301-314`](/Users/m1/.jam/cfg/artifacts/9992e82e1b2b9389258788309124300a5dd0c2a404293cbca9ca3b0338485ad5/stage-1.md:301-314).

U7 — Implement Docker, startup, and runtime safety.
- What changes: Add a small Dockerfile, immutable build artifact, persistent `/data` volume configuration, `PORT` handling, `/health`, exact RUN.md build/start commands, and no runtime outbound networking.
- What proves it: The image starts in under 60 seconds, binds on the mapped port, serves first health response, remains under 2 vCPU/3 GiB, and handles 50 in-flight requests.
- Invariant: Runtime behavior depends only on state and request data, never host time or outbound services.

U8 — Add verification and final reporting.
- What changes: Add unit/integration tests plus a Docker harness for import/export, process kill/restart, 50 concurrency, timeout budgets, resource bounds, and every Done When.
- What proves it: Small/max-size fixtures exercise all endpoints and limits, and a fixed test command reports pass/failure with no hidden setup.
- Invariant: Tests compare observable status/body/state properties rather than implementation internals.

## Final gate

- `docker build` succeeds in `stage-1/`.
- The exact commands in `stage-1/RUN.md` start the image with `-e PORT=<port>` and an exposed port mapping.
- `/health` is 200 before 60 seconds, and no outbound runtime request occurs.
- The test suite passes contract precedence, strict schemas, caller ownership, release/advisory, scan/change, exposure, plan, summary, retry, reset/import/export, restart, and concurrency cases.
- A 300-deployment/600-advisory/3000-release fixture remains under 2 vCPU and 3 GiB and handles 50 in-flight requests while individual mutation/read requests meet their timeout target.
- `git diff --check` passes, the plan itself is committed on `exposure-stage1`, and the report names its exact commit and spec-section coverage.

## Unverified

- U6: The quarter-loss test fixture and whether an implementation must match the starting policy exactly versus only prove no worse loss are test-harness choices.
- U7: The ticket worktree has no base Docker/runtime conventions; exact implementation tooling and test command remain the implementer's choice within the resource and offline constraints.
