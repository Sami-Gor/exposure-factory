# Plan — Exposure Stage 2: ecosystems and the dashboard

## Scope

DW1. Preserve the Stage 1 HTTP contract and add all Stage 2 behavior in `stage-2/`; the
Stage 2 specification explicitly keeps Stage 1 requirements in force. (`stage-2.md:3-9`;
`stage-1.md:1-32`)

DW2. Implement the four ecosystems (`plain`, `wren`, `heron`, `crane`), ecosystem-aware
package records and filtering, ecosystem-specific version validation/order/equivalence,
shared-slot planning, yanks, freezes, and Stage 1 state import. (`stage-2.md:11-170`)

DW3. Serve the specified operations dashboard locally, including its required test IDs,
token behavior, summary, ecosystem filter, first-50 exposure rows and pre-open visibility
rules. (`stage-2.md:172-196`)

DW4. Deliver `stage-2/Dockerfile`, `stage-2/RUN.md`, and tests; the service must accept
`PORT`, run with no outbound access, serve `/health`, and retain state across container
restarts. (User request; `stage-1.md:34-57`)

## Out of scope

- Changing `stage-1/`; Stage 1 is the compatibility baseline and the user explicitly
  restricted Stage 2 work to `stage-2/`.
- Adding ecosystems, package-manager behavior, endpoints, dashboard features, or background
  network services not required by the Stage 2 specification.
- Migrating an existing Stage 1 SQLite database in place. Stage 2 explicitly requires
  importing a Stage 1 service's exported document; it does not specify a database-file
  migration. (`stage-2.md:166-170`)
- Installing or deploying packages to the fleet; Stage 1 states that the service plans
  upgrades but does not execute them. (`stage-1.md:8-19`)

## Findings

F1. Stage 1 keys releases by `(package, version)` and advisories by `advisory_id`; package
references in deployments and exposures contain only `package`. Stage 2 makes identity
`(ecosystem, package)`, so every affected primary key, lookup, join, uniqueness check and
serialized package record must be updated together. (`stage-1/server.py:52-76`;
`stage-1/server.py:506-552`; `stage-2.md:13-33`)

F2. The Stage 1 version helper accepts only plain three-component versions, and plan
generation sorts those tuples and limits `len(upgrades)` directly. Stage 2 requires
four different version relations and a slot count that groups non-plain upgrades by
ecosystem/package/equivalent target version. (`stage-1/server.py:17-29`;
`stage-1/server.py:773-815`; `stage-2.md:38-120`; `stage-2.md:122-134`)

F3. Stage 1 GET serializers omit ecosystem, and its idempotency store retains completed
status and response JSON. Stage 2 requires ecosystem alongside package records, while
also requiring a pre-export Stage 1 response to be replayed exactly after import. New
response serialization and imported replay must therefore remain distinct: do not rewrite
saved response bodies during import. (`stage-1/server.py:754-771`;
`stage-1/server.py:194-212`; `stage-2.md:21-29`; `stage-2.md:166-170`)

F4. Stage 1 export uses the `exposure-stage1` format marker, version 1, and HMAC-SHA256
integrity over canonical state with a fixed format key; its state includes all completed
idempotency responses. Stage 2 import must recognize this exact legacy envelope, validate
it before mutation, translate plain packages to the Stage 2 representation, and preserve
the imported quarter and replay records. (`stage-1/server.py:13-23`;
`stage-1/server.py:817-918`; `stage-2.md:166-170`)

F5. Stage 1 plan generation filters only by maintenance windows and counts one upgrade as
one slot; it has no yank or freeze state. Stage 2 needs release eligibility, frozen-day
exclusion, and slot accounting at candidate selection time, not as output-only decoration.
(`stage-1/server.py:773-815`; `stage-2.md:122-164`; `stage-2.md:198-204`)

F6. The baseline is a standard-library Python HTTP server backed by SQLite, with a
threaded server, `PORT`, and a `/data` Docker volume; it has no HTML route or dashboard.
It is a concrete compatibility and persistence foundation, not an existing UI to extend.
(`stage-1/server.py:10-14`; `stage-1/server.py:259-266`; `stage-1/server.py:919-921`;
`stage-1/Dockerfile:1-9`; `stage-1/RUN.md:1-13`)

F7. The repository's workflow convention keeps the stage plan and implementation artifacts
inside their stage directory, and uses separate plan, implementation and code-review gates.
(`FACTORY.md:5-16`; `README.md:5-10`)

## Decisions

D1 — Directed: Work only in `/Users/m1/exposure-factory-stage2`, branch `exposure-stage2`,
based on `main`; all Stage 2 artifacts live in `stage-2/`. Do not change `stage-1/`, push,
open a PR, or merge. The measured starting commit is
`d52457ad86b2d870942c5ea56e2405b2feb6c35d`. (User request; measured repository state.)

D2 — Directed: Keep all Stage 1 requirements unless Stage 2 explicitly extends or changes
them. Use the existing `Authorization: Bearer <token>` contract selected for Stage 1; the
masked placeholder in the spec is not a blocker. (`stage-2.md:3-4`; Stage 1 auth ruling
and `stage-1/server.py:161-189`)

D3 — Settled: An omitted input `ecosystem` means `plain`; reject any other value outside
the four named ecosystems with `422 validation_failed`. Include ecosystem in every current
response record that names a package, including `plain`; preserve the old stored status
and response body exactly for a repeated imported Stage 1 request. (`stage-2.md:13-29`;
`stage-2.md:166-170`; `stage-1/server.py:194-212`)

D4 — Settled: Package identity and all package-scoped operations use `(ecosystem,
package)`. Version equality, ordering, duplicate released-version checks, release
existence, range membership and “newer than” use the ecosystem comparator, never raw text
equality. Retain the original request spelling in records and responses where the spec
requires it. (`stage-2.md:13-19`; `stage-2.md:38-51`)

D5 — Recommended: Implement small, explicit validators and comparators for each ecosystem
in the service rather than depending on host package-manager libraries. This keeps the
specified ordering exact and runtime behavior independent of external packages or network
access. (`stage-2.md:38-120`; `stage-1.md:34-57`)

D6 — Settled: The dashboard page and its assets are served by this service and make no
requests to another host. Before a successful `dashboard-open`, do not render summary or
exposure elements; on invalid ops token, show the required error and no fleet data.
(`stage-2.md:172-196`)

D7 — Recommended: Retain SQLite-backed durable state and the baseline standard-library
HTTP server unless implementation evidence shows a correctness or resource constraint.
Use one transactional state transition for persisted state and its idempotency response;
the existing baseline already uses SQLite and a persistent `/data` volume.
(`stage-1/server.py:39-88`; `stage-1/Dockerfile:3-9`)

D8 — Settled: Stage 1 import accepts only a valid Stage 1 service export, maps every
package to `plain`, preserves highest accepted day, quarter history and stored completed
responses, and changes no state when validation fails. A replay after import returns the
original status and body; later reads and mutations use Stage 2's ecosystem-aware schema.
(`stage-2.md:166-170`; `stage-1/server.py:817-918`)

D9 — Assumed: Stage 2's native export format may be versioned separately from the Stage 1
format, while Stage 1 export import remains supported. If the harness instead requires
Stage 2 exports to retain the Stage 1 outer format, revise only the Stage 2 export format;
do not weaken Stage 1 import integrity or compatibility. (`stage-2.md:166-170`;
`stage-1/server.py:817-857`)

## Units

U1 — Implement ecosystem-specific version and package identity primitives.

- What changes: Add strict ecosystem selection/defaulting; validators and total orderings
  for plain, wren, heron and crane; semantic version equality; and a package key combining
  ecosystem and name. Cover numeric bounds, malformed forms, 64-character maximum,
  leading-zero rules, prerelease/build behavior, heron epochs/releases/suffixes, and crane
  epochs/segments/revisions. Keep input version spelling for persisted/request-derived
  records. (`stage-2.md:11-120`)
- What proves it: Table-driven valid/invalid inputs and ordering/equivalence cases for
  each ecosystem; the same package name in two ecosystems remains distinct; equivalent
  spellings are treated as the same released version while retaining request spelling in
  the response. (`stage-2.md:13-19`; `stage-2.md:38-120`)
- Invariant: Every comparison for a package uses that package's ecosystem order, and
  version text is never normalized in a user-visible record. (`stage-2.md:40-51`)

U2 — Extend durable state, serialization, and transfer.

- What changes: Add ecosystem dimensions to releases, advisories, deployment package
  snapshots, scans, exposures, upgrades and persisted query state; include ecosystem on
  output records. Make release/advisory/version uniqueness semantic. Extend native
  export/import transactionally, and accept authentic Stage 1 exports by validating the
  Stage 1 format before mapping packages into `plain`. Preserve imported completed response
  bodies exactly. (`stage-2.md:17-33`; `stage-2.md:45-51`; `stage-2.md:166-170`;
  `stage-1/server.py:52-86`; `stage-1/server.py:817-918`)
- What proves it: A Stage 1 export fixture imports and reproduces legacy response retries,
  quarter/highest-day state and plain package behavior; a native Stage 2 round trip
  preserves all ecosystems, yanks, freezes, plans and retry records. Invalid/foreign
  documents leave exported state unchanged. (`stage-2.md:166-170`; `stage-1/server.py:817-918`)
- Invariant: Import is all-or-nothing; failed validation never changes state, and
  committed state plus any completed idempotency response survives a process/container
  restart. (`stage-1.md:276-299`; `stage-2.md:166-170`)

U3 — Preserve and extend the Stage 1 API and exposure lifecycle.

- What changes: Preserve Stage 1 route status codes, caller authorization/ownership,
  strict fields, validation precedence, stale-day rules, idempotency and effective-day
  behavior. Add optional ecosystem to release/advisory/scan package objects (default
  plain); scope all package/release/range/exposure logic by ecosystem; sort deployment
  packages by ecosystem then package; add the validated `ecosystem` exposure filter.
  Keep exposure opening/closing and fixed `fix_by` behavior. (`stage-1.md:59-90`;
  `stage-1.md:107-234`; `stage-1.md:253-299`; `stage-2.md:13-51`)
- What proves it: Regression coverage for every Stage 1 endpoint and first-failure order,
  plus cross-ecosystem same-name isolation, default-plain requests, ecosystem-aware
  responses and sorting, ecosystem query validation, mixed-ecosystem scan replacement,
  advisories and exposure lifecycle. (`stage-1/server.py:259-379`;
  `stage-1/server.py:379-737`; `stage-1/test_stage1.py:64-177`;
  `stage-2.md:17-36`)
- Invariant: Stage 1 requests without ecosystem continue to address `plain`; no package in
  one ecosystem can satisfy, expose, or mutate the same-named package in another.
  (`stage-2.md:13-19`)

U4 — Add yanks and freezes.

- What changes: Add idempotent `POST /yanks` feed operation with semantic released-version
  lookup and original release spelling in its response; add idempotent `POST /freezes` for
  ops or the owning team, validating path/ownership/day/range in the Stage 1 precedence.
  Persist both records and include them in state transfer. (`stage-2.md:136-164`;
  `stage-1.md:59-90`; `stage-1.md:276-299`)
- What proves it: Unknown and already-yanked releases return the specified conflicts;
  scan of a yanked release remains accepted, but no plan selects it. Team freezes affect
  only owned deployments; unknown/cross-team deployment is 404. Freeze endpoints are
  idempotent across retry and restart, and plans on every inclusive frozen day exclude that
  deployment regardless of its windows. (`stage-2.md:144-164`)
- Invariant: A yank changes plan eligibility from its day forward, not scan admissibility;
  a freeze excludes a deployment only for the inclusive requested days. (`stage-2.md:149-164`)

U5 — Implement ecosystem-aware plan candidates and shared slots.

- What changes: Extend the Stage 1 starting policy using ecosystem version order, equivalence,
  ranges and releases; exclude yanked targets and deployments frozen on plan day; enforce
  windows and one-upgrade-per-deployment/package. Count each plain upgrade as one slot and
  group wren/heron/crane upgrades to the same ecosystem/package/equivalent target version
  into one slot. Choose the oldest eligible release as released, skip infeasible exposures,
  continue the candidate walk, and preserve plan-only/no-deployed-state-mutation behavior.
  (`stage-1.md:20-28`; `stage-1.md:236-251`; `stage-1.md:301-314`;
  `stage-2.md:122-134`; `stage-2.md:198-204`)
- What proves it: Fixtures distinguish plain per-deployment slots from shared ecosystem
  slots, equivalent target spellings, distinct target versions/ecosystems, zero/exhausted
  slots, no eligible target, released spelling, window/freeze exclusions, yanked versions,
  risk tie-breaks, and that fewer than available slots is emitted only when no additional
  closing upgrade is allowed. Compare quarter loss against the Stage 2 starting policy.
  (`stage-2.md:122-134`; `stage-2.md:198-204`; `stage-1.md:301-314`)
- Invariant: Every emitted upgrade is newer than the running version, closes an open
  exposure, targets a non-yanked released version, obeys window/freeze and uniqueness
  constraints, and consumes no more than `slots` under Stage 2 slot equivalence. A plan
  does not alter the scan-reported deployment state. (`stage-1.md:20-28`;
  `stage-2.md:122-164`)

U6 — Serve the operations dashboard.

- What changes: Add same-origin `GET /dashboard` HTML and self-hosted assets. Provide the
  ops token input, open and refresh actions, required summary fields, five ecosystem-filter
  options, and up to the first 50 correctly ordered exposure rows with required IDs and
  exact package/version/due/state values. Refresh retains token and selected filter.
  Before opening, render no summary/exposure fields. Invalid token shows a visible error
  and no fleet data. (`stage-2.md:172-196`)
- What proves it: A browser-level check asserts all required IDs, visibility before/after
  open, invalid-token no-data behavior, correct summary, filtering/order/limit, row field
  values and state precedence, refresh state retention, and that every loaded resource is
  same-origin. (`stage-2.md:172-196`)
- Invariant: No fleet data is exposed in the page before a successful authorized read or
  after a failed ops-token read; filtering and rendering do not alter service state.
  (`stage-2.md:174-196`)

U7 — Deliver and verify the offline persistent service.

- What changes: Add `stage-2/Dockerfile`, `stage-2/RUN.md`, and tests. Build the complete
  runtime into the image; bind to the configured `PORT`; persist state on a volume;
  serve `/health`; require no outbound runtime network. Include repeatable local tests and
  exact build/start commands. (`stage-1.md:34-57`; `stage-1/server.py:13-14`;
  `stage-1/server.py:259-266`; `stage-1/Dockerfile:1-9`; `stage-1/RUN.md:1-13`;
  user request)
- What proves it: The documented build/start commands need no manual setup; a container
  with runtime networking disabled serves `/health`, all tests pass, and committed
  releases, freezes, idempotent replies and imported state survive an abrupt container
  restart. The Stage 1 runtime ceilings remain: 60 seconds to healthy, 50 in-flight
  requests, 2 vCPU/3 GiB, and specified request budgets. (`stage-1.md:34-57`;
  `stage-1.md:276-299`; user request)
- Invariant: Every successful mutation is durably committed before its response; state
  survives an ungraceful restart, and service behavior does not depend on host time or
  outbound services. (`stage-1.md:43-57`; `stage-1.md:276-299`)

### Dependency order

U1 precedes U2-U5; U2 precedes all stateful endpoint and dashboard work; U3 and U4 precede
U5; U3 precedes U6; U2-U6 precede U7's integrated verification. Implementer may work
concurrently only where these dependencies and shared files do not overlap.

## Final gate

- `python3 -m unittest discover -s stage-2 -p 'test_*.py'` passes the Stage 1 regression
  contract and all Stage 2 proofs above.
- `docker build -t exposure-stage2 stage-2` succeeds, and the exact start command in
  `stage-2/RUN.md` runs the service with `PORT` and persistent storage.
- With container networking disabled, `/health` is 200 within 60 seconds; browser and API
  requests work without external hosts; durable state and idempotent responses are
  unchanged after an ungraceful restart using the same volume.
- Stage 1 import accepts authentic Stage 1 exports and rejects foreign/tampered input
  without state change; legacy completed responses replay exactly.
- Plan fixtures satisfy the Stage 2 slot and eligibility rules, including a quarter-loss
  comparison against the starting policy.
- `git diff --check` passes and the only changed paths for Stage 2 work are under
  `stage-2/`; the final report names the exact measured implementation-review commit.

## Unverified

- U6 requires an actual browser-compatible check; baseline Stage 1 has no browser tooling
  or UI conventions. The implementer should select tooling compatible with the available
  environment while asserting the required DOM-visible behavior and same-origin assets.
- The Stage 2 specification defines comparator rules, but does not require a particular
  internal storage representation. The implementation must demonstrate semantic equality
  and preserve original version spellings regardless of that choice.
- The user has requested a maximum of two plan-review rounds; this plan has not yet been
  independently reviewed or implemented, so none of its proofs have passed.
