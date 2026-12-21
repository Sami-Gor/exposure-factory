# Plan — Exposure Stage 3: dependencies and reading the past

## Scope

DW1. Preserve every Stage 1 and Stage 2 HTTP, persistence, idempotency, security,
dashboard, offline and runtime requirement, and implement all Stage 3 behavior in
`stage-3/` only. (`stage-3.md:1-9`; `stage-2.md:1-204`; `stage-1.md:1-314`)

DW2. Add release `requires` (up to 10 same-ecosystem package/range requirements per
release), requirement evaluation, top-level packages and exposure `via`, with release
records always showing `requires` (`[]` when absent). (`stage-3.md:11-41`)

DW3. Enforce upgraded plan rule 3 (atomic same-day requirements) and rule 4 (maximal
under addable closing upgrade sets), including the updated §14 starting policy with
re-walk and minimal closing-set fallback. (`stage-3.md:43-62`; `stage-3.md:94-110`;
`stage-2.md:122-164`; `stage-2.md:198-204`)

DW4. Support `as_of` for `GET /exposures`, `GET /summary` and
`GET /deployments/{deployment_id}` with the specified validation precedence and
historical fields, and keep current (no-`as_of`) behavior unchanged.
(`stage-3.md:64-84`; `stage-1.md:10-18`; `stage-1.md:236-275`)

DW5. Accept Stage 2 service exports byte-compatibly on import (releases require nothing,
ecosystems preserved, quarter continues, pre-export completed responses replay exactly,
`as_of` lower bound), retain Stage 1 import compatibility, and add a native Stage 3
export/import format that preserves the full history needed for `as_of`.
(`stage-3.md:86-92`; `stage-1.md:276-299`; `stage-2.md:166-170`)

DW6. Deliver `stage-3/server.py`, `stage-3/Dockerfile`, `stage-3/RUN.md`, repeatable
tests and proof artifacts under `stage-3/`; the service accepts `PORT`, needs no runtime
outbound network, serves `/health`, and survives an ungraceful container restart.
(`stage-1.md:34-57`; user request)

## Out of scope

- Editing `stage-1/` or `stage-2/`; they are read-only compatibility baselines.
- Changing Stage 2 dashboard requirements, adding new endpoints, or changing the
  dashboard to display `requires`/`via`/historical views.
- Implementing service code in this planning deliverable, pushing, opening a PR or
  merging.
- In-place migration of an existing Stage 1/2 SQLite database file. As in Stage 2,
  state moves by export/import; the Stage 3 schema is created fresh in `/data`.
  (`stage-2/PLAN.md:18-27`)
- Executing fleet upgrades, scans or notifications; the service only plans and reports.

## Findings

F1. Stage 2 stores release rows as `(ecosystem, package, version, day, yanked)` with
primary key `(ecosystem, package, version)` and validates release bodies in
`valid_mutation_body` and `dispatch_mutation`. Stage 3 adds a `requires` column and
optional request field; the response record must always include `requires`, including
`[]`. Existing stored idempotency response bodies must not be rewritten.
(`stage-2/server.py:268-270`; `stage-2/server.py:709-735`; `stage-2/server.py:843-858`;
`stage-3.md:11-29`)

F2. Requirement lookup must find the release of the version a deployment runs by
ecosystem semantic equality (`cmp_version == 0`), not string equality: Stage 2 keeps the
caller's version spelling and treats e.g. Wren build metadata, Heron trailing zeroes and
Crane omitted/zero revisions or leading zeroes as the same version.
(`stage-2/server.py:24-249`; `stage-2.md:38-120`; `stage-3.md:23-29`)

F3. `reconcile_exposures` currently keeps only one row per
`(deployment_id, advisory_id)` and `DELETE`s rows when an exposure closes. Stage 3
historical reads must recover exposures open at the end of any `as_of` day, with their
original `opened_day`, `fix_by` and reopen-as-new-exposure history, so closed intervals
must be retained rather than deleted. (`stage-2/server.py:280-283`;
`stage-2/server.py:400-427`; `stage-3.md:64-84`)

F4. The `scans` table already stores one row per `(deployment_id, day)` and the
`changes` table already stores per-day changes, so historical deployment packages,
`last_scan_day`, criticality and windows can be reconstructed for a day by taking only
rows with `day <= as_of`. The current `deployments` row stores only the latest scan.
(`stage-2/server.py:276-279`; `stage-2/server.py:390-398`; `stage-2/server.py:1127-1133`;
`stage-3.md:64-84`)

F5. Current `GET /exposures`, `GET /summary` and `GET /deployments/{id}` read only
current state at `highest_day`; only `/exposures` has query parsing and none accepts
`as_of`. Stage 3 needs shared historical reconstruction, `as_of` validation after
`limit` and `after`, and the lowercase historical field formulas.
(`stage-2/server.py:429-543`; `stage-3.md:64-84`)

F6. `make_plan` is a one-pass greedy candidate walk. It counts Stage 2 shared slots and
filters windows, freezes and yanks, but has no requirement check, does not re-walk after
adding, and cannot add a multi-upgrade helper set. Stage 3 rule 3 evaluates all upgrades
of one deployment atomically and rule 4 requires maximality under addable closing sets;
the updated starting policy uses re-walk and a minimal-set fallback.
(`stage-2/server.py:1065-1125`; `stage-3.md:43-62`; `stage-3.md:94-110`)

F7. Stage 2 export is `{"format":"exposure-stage2","version":2,"state":...,"integrity":...}`
signed with `STAGE2_SECRET`; `import_state` also accepts Stage 1 exports. Stage 3 must
continue accepting both exact legacy formats while adding a native Stage 3 format that
includes release `requires` and exposure interval history, plus a persisted `as_of`
floor for legacy imports. Stored idempotency status/response text remains verbatim.
(`stage-2/server.py:1141-1280`; `stage-3.md:86-92`; `stage-1.md:276-299`)

F8. Stage 2 already provides the dashboard page, Stage 2 test suite, browser/dashboard
proof scripts, load/container-limit probes, `Dockerfile` and `RUN.md`; these are the
delivery pattern to carry into `stage-3/`, adapting release expectations to include
`requires` and exposure expectations to include `via`.
(`stage-2/server.py:545-608`; `stage-2/Dockerfile`; `stage-2/RUN.md`;
`stage-2/PROOF.md`; `stage-2/test_stage2.py`)

## Decisions

D1 — Directed: Work only in `/Users/m1/exposure-factory-stage3` on branch
`exposure-stage3`, based on measured commit
`5b51a25aa0df3411c80b64a0a94ed61d9caa966c`; all changes stay under `stage-3/`. Do not
modify `stage-1/` or `stage-2/`, push, open a PR or merge. Report the exact plan commit
hash to Delivery Manager. (Task brief; measured repository state.)

D2 — Settled (`requires` input/record): `requires` is optional on `POST /releases`.
Allowed key sets are `{package,version,day}`, `{ecosystem,package,version,day}` and the
same two with `requires`. When present it must be a list of 0–10 objects, each with
exactly `{package,range}` and no `ecosystem` field; target package must match
`NAME_RE`, differ from the release package, and not repeat an earlier target. `range`
must have exactly `{introduced,fixed}`; each bound is null or a valid version of the
release's ecosystem (≤64 chars), and when both are versions `introduced` is older than
`fixed` in that ecosystem's order. The target need not be released/run. Release records
always include `requires`, preserving request order and original bound/version
spellings, and use `[]` when absent. Any violation is `422 validation_failed`.
(`stage-3.md:11-29`; `stage-1.md:85-90`)

D3 — Settled (requirement relation, top-level, `via`): On a deployment, package `P`
**requires** package `Q` when the deployment runs `P` at a version whose semantically
matching release lists a requirement targeting `Q` (same ecosystem). The requirement
**holds** only when the deployment also runs `Q` and its running version is inside the
requirement range in ecosystem order. The requirement relation (for top-level/`via`) is
structural: it comes from listed requirements of running releases, regardless of
whether the range currently holds. A running package is **top-level** iff no other
running package requires it. For an exposure's package `X`, `via` is the sorted,
deduplicated list of package names of top-level running packages that reach `X` by
following zero or more requirement edges among packages the deployment runs (`X`
itself is included when top-level). Requirements are same-ecosystem, so traversal and
sorting are within the exposure's ecosystem; use package-name string order. Return `[]`
when no top-level package reaches `X` (e.g. a cycle with no top-level entry). State with
no requirements makes every running package top-level, so an exposure's `via` is
`[its own package]`, including after Stage 1/2 imports. `via` is computed from the
deployment's running packages/releases at the requested day, never stored as mutable
state. (`stage-3.md:23-41`; `stage-1.md:85-90`)

D4 — Settled (rule 3): For each deployment, apply all of that deployment's plan
upgrades simultaneously to its running packages. The combined plan for that deployment
must satisfy: upgrades only of running packages, newer than the running version, to
released non-yanked versions (stored release spelling), windows include plan day, not
frozen on plan day, at most one upgrade per deployment+package, total plan slots ≤
`slots` (Stage 2 slot identity: one slot per plain upgrade; shared slot per
`(ecosystem,package,equivalent target version)` for wren/heron/crane across
deployments), and both requirement clauses evaluated on the post-upgrade state: (a)
every requirement listed by the target release of each upgraded package holds; (b)
every requirement listed by the post-upgrade release of every running package that
targets an upgraded package holds. Requirements between two non-upgraded packages are
not newly constrained by rule 3. A plan never changes scan-reported deployment state.
(`stage-3.md:43-62`; `stage-2.md:122-164`; `stage-1.md:20-28`)

D5 — Settled (rule 4 and updated §14 policy): Implement the Stage 3 starting policy
combined with the inherited Stage 2 policy rules (ecosystem version order, shared slot
counting, frozen-day exclusion, non-yanked releases, release spelling), with these
details:
- Build the §14 list of open exposures on deployments whose windows include the plan
  day, that are not frozen on that day, and that some non-yanked released version newer
  than the running version would close; rank by weight on plan day descending, then
  lower `deployment_id`, then lower `advisory_id`.
- Walk the ranked list in order. For an exposure, if the plan has no upgrade for its
  deployment+package, try closing versions of its package in ascending ecosystem order
  and add the oldest one for which adding that single upgrade to the current plan still
  satisfies rule 3 (including all upgrades already in the plan for that deployment,
  slots, and requirements). If none is allowed, pass over the exposure. Whenever the
  walk adds an upgrade, restart the walk from the top of the list.
- If a full walk adds nothing, scan the ranked list from the top for the first exposure
  not already closed by an existing plan upgrade whose deployment+package has no plan
  upgrade and for which a non-empty set of upgrades of that deployment, allowed by
  rule 3 to be added to the current plan together, would close the exposure. Add a
  closing set with the fewest added upgrades, then restart the walk. Stop when no list
  exposure has such a set.
- A set may include helper upgrades of any running packages needed to satisfy rule 3
  requirements (e.g. upgrading clients while upgrading a requirement target); all
  eligibility, one-per-package, shared-slot and atomic requirement clauses apply to
  existing plan upgrades plus the set. Existing plan upgrades are fixed and count
  toward the plan, not toward the added set's cardinality.
- Tie-break deterministic policy choices: walk target oldest eligible; fallback choose
  minimum added cardinality, then lexicographically smallest sorted
  `(ecosystem, package, version-in-ecosystem-order)` tuple. Plan response upgrade order
  is policy addition order.
- At stop, rule 4 holds because any addable closing upgrade must upgrade the exposed
  package of an exposure on the list; the walk and fallback have exhausted both single
  upgrades and multi-upgrade sets. With fewer than `slots` slots remaining, this policy
  still leaves the plan maximal under rule 3.
(`stage-3.md:43-62`; `stage-3.md:94-110`; `stage-1.md:301-314`; `stage-2.md:198-204`)

D6 — Settled (`as_of` query validation): On `GET /exposures`, `GET /summary` and
`GET /deployments/{id}`, `as_of` must be a canonical non-negative decimal integer
string (`0` or `[1-9][0-9]*`, no sign/leading zero/whitespace/empty value), between 0
and the current highest accepted day inclusive, and at least the persisted legacy
import floor. Anything else, including duplicate query values, is `422
validation_failed`. On `/exposures`, validate `as_of` after the existing unknown-key,
duplicate, `ecosystem`, `deployment_id` syntax, `limit` and `after` checks and before
the deployment existence/ownership `404` state check. On `/summary`, validate it before
producing the response; preserve Stage 2's treatment of unrelated query keys. On
`GET /deployments/{id}`, keep path-role/auth and unknown/cross-team deployment `404`
resolution before query validation, consistent with §4 path-id ordering, then validate
`as_of` before constructing the response. Without `as_of`, behavior is exactly the
Stage 2 current-state path.
(`stage-3.md:64-84`; `stage-1.md:85-90`; `stage-1.md:59-90`)

D7 — Settled (historical exposure state): Store exposure intervals as rows with a
surrogate id, `(deployment_id, advisory_id, ecosystem, package, version, opened_day,
fix_by, closed_day)`, with at most one open row per deployment+advisory. Reconcile on
advisory creation and scan (the only mutations changing rule-2 holdings) using the
request `day`: holding open rows update version/package; non-holding open rows get
`closed_day = day`; newly holding pairs insert a new row with `opened_day = day` and
computed `fix_by`; a later reopen inserts a new row. `fix_by` never changes for an
interval. For `as_of = D`: deployment criticality/windows come from the reset values
plus changes with `day <= D` in day order; deployment packages and `last_scan_day` come
from the latest scan row with `day <= D` (packages `[]` and `last_scan_day` null when
none); open exposures are interval rows with `opened_day <= D` and (`closed_day IS
NULL OR closed_day > D`), joined to the deployment's package version at `D` and
advisory publication by `D`; `exploited = exploited_day <= D`; `overdue = D > fix_by`;
`via` uses releases/running versions at `D`. Current no-`as_of` reads equal `as_of =
highest accepted day`. (`stage-3.md:64-84`; `stage-2/server.py:400-427`;
`stage-2/server.py:1127-1139`)

D8 — Settled (historical summary and deployment responses): With `as_of`, `/summary`
sets `day = as_of` and computes `open_exposures`, `overdue`, `exploited_open` and
`risk` from the exposures open at end of `as_of` using criticality at `as_of`, severity,
`×10` when `exploited_day <= as_of`, and `×5` when `as_of > fix_by`. With `as_of`,
`GET /deployments/{id}` returns the deployment's `team_id`, then the historical
`criticality`, `windows`, sorted scan-reported `packages`, and `last_scan_day` (`null`
when no scan ≤ `as_of`). Other `/exposures` query parameters (`deployment_id`,
`ecosystem`, `limit`, `after`) apply unchanged to the historical exposure set, with
existing order and `has_more` semantics. (`stage-3.md:64-84`; `stage-1.md:236-275`;
`stage-2.md:17-36`)

D9 — Settled (import compatibility and floor): `POST /_test/import` accepts the native
Stage 3 document, the exact Stage 2 `exposure-stage2` v2 document with `STAGE2_SECRET`,
and the exact Stage 1 `exposure-stage1` v1 document with `STAGE1_SECRET`. Validation
(envelope keys, format/version, state shape and row fields, integrity HMAC) happens
before mutation; any failure or malformed document is `422 validation_failed` with
state unchanged. Stage 2 import maps releases to `requires = []`, keeps every
ecosystem, restores tokens/teams/deployments/releases/advisories/scans/changes/
exposures/plans/freezes/idempotency/token-history and highest accepted day, maps
exported open exposures to open intervals, and keeps stored idempotency status/response
text verbatim so a pre-export completed response replays exact bytes. Stage 1 import
stays Stage 2-compatible with `plain` mapping and empty requires. After a legacy
(Stage 1 or Stage 2) import, persist an `as_of` floor equal to the imported highest
accepted day (the document's highest accepted `day`/`highest_day`; not derived from
`fix_by` or freeze `until`); `as_of` below it is `422 validation_failed`. This is
needed because legacy exports lack closed-exposure intervals. The floor survives native
Stage 3 export/import and is cleared by reset. (`stage-3.md:86-92`;
`stage-2/server.py:1141-1280`)

D10 — Settled (native export): `GET /_test/export` returns a service-owned
`exposure-stage3` v3 document with `STAGE3_SECRET` integrity over canonical state,
including all Stage 2 state plus release `requires`, exposure interval rows with
`closed_day`, and meta `as_of_floor`. Native round-trip reproduces current and all
allowed historical `as_of` behavior exactly, including legacy-import floors and exact
idempotency replays. Foreign/tampered/invalid documents leave state byte-identical
(the test can compare export before/after). (`stage-1.md:276-299`;
`stage-3.md:86-92`)

D11 — Settled (implementation and performance): Keep the standard-library Python
HTTP service, threaded server and SQLite durable store from Stage 2. Commit state and
idempotency response in the same transaction; commit before responding. For plan
generation, preload/cache release rows, parsed/compared versions, requirements,
deployment packages, changes and freezes once per request; avoid repeated SQL or
comparator work inside policy walks and set search; bound minimal-set search by
remaining slots and deployment package count with pruning/memoization so the 1-second
`POST /plans` budget remains achievable. Preserve the Stage 2 shared-slot and
validation behavior and the dashboard page unchanged (extra exposure `via` field is
harmless to rendering). (`stage-1.md:34-57`; `stage-2/server.py:545-608`;
`stage-2/server.py:1065-1125`)

## Units

U1 — Extend the durable schema and historical exposure state.

- Files: `stage-3/server.py` (schema, DB helpers, reset, reconcile).
- Changes: Add `requires` storage for releases; replace the one-row-only exposures
  table with interval rows (surrogate id, `closed_day`, partial unique index on open
  deployment+advisory); add persisted `as_of_floor` meta (default 0); update reset to
  clear intervals/floor and recreate initial state; update `reconcile_exposures` to
  close/set/insert intervals per D7 while preserving `opened_day`/`fix_by` and version
  updates for continuing exposures. Keep scan/change history tables and persistence
  behavior. (`stage-3.md:11-29`; `stage-3.md:64-84`; `stage-1.md:43-57`)
- Proofs: open→update-version→close→reopen produces distinct intervals with correct
  opened/closed days and fixed `fix_by`; same-day close/reopen leaves the reopened row
  open at end of day and excludes the closed one; reset clears history; restart keeps
  intervals/requires/floor. (`stage-3.md:23-41`; `stage-3.md:64-84`)
- Invariant: At most one open interval per deployment+advisory; interval history is
  append/close-only except version updates while open; every successful mutation is
  durably committed before its response.

U2 — Add release `requires` validation, storage, response records and semantic lookup.

- Files: `stage-3/server.py` (release body validation, dispatch, serialization,
  release lookup helpers).
- Changes: Accept exactly the D2 key sets; validate presence/type/count/item
  keys/package name/self/duplicate target/range bounds and ecosystem ordering; store
  canonical `requires` (including explicit empty list); return `requires` on every new
  release record with preserved request order and spellings; keep legacy stored
  idempotency responses untouched; provide cached semantic release lookup by
  `(ecosystem, package)` and version comparator and helpers to parse requirements.
  (`stage-3.md:11-29`; `stage-2.md:38-120`)
- Proofs: valid `requires` with/without ecosystem and `[]`; invalid shapes (extra
  field, ecosystem inside requirement, >10, self, duplicate target, bad package name,
  bad bound for ecosystem, `introduced >= fixed`, null/non-list); response record
  always shows `requires`; semantic equivalence lookup works across Wren build
  metadata, Heron padded releases/epochs/suffixes and Crane leading zeroes/revisions.
  (`stage-3.md:11-29`; `stage-2.md:38-120`)
- Invariant: `requires` validation is body validation before idempotency/stale checks
  as inherited; record requires spellings are never normalized; old stored response
  bytes replay unchanged.

U3 — Implement requirement evaluation, top-level packages and exposure `via`.

- Files: `stage-3/server.py` (requirement graph builder, exposure serializer, current
  and historical read paths).
- Changes: Build the per-deployment requirement graph from running release requires
  using semantic release lookup; compute top-level set and reverse reachability;
  compute sorted deduplicated `via` package names including self for top-level and
  `[]` when unreached; add `via` to every exposure record in current and `as_of`
  responses (not persisted). Handle help/cycles, same-name packages in different
  ecosystems, requirement target absent from deployment, and requirement ranges that
  do/do not hold. (`stage-3.md:23-41`; `stage-3.md:64-84`)
- Proofs: spec-style `via` with api/worker; multiple top-level sorted; no repeats;
  self top-level singleton; cycle with/without top-level ancestor → `[]` or ancestor
  list; non-holding range still creates edge/top-level exclusion; requirements in one
  ecosystem do not link same-named package in another; imported Stage 2/1 state yields
  `via = [exposure package]`; `via` changes after scans/release-version requirement
  differences; historical `via` differs from current when deployment state changed
  later. (`stage-3.md:23-41`; `stage-3.md:64-84`; `stage-2.md:13-19`)
- Invariant: `via` always derives from the deployment state and release requirements
  applicable at the requested day, is package-name sorted/deduplicated, and never
  alters exposure openness. (`stage-3.md:30-41`)

U4 — Implement `as_of` reads for exposures, summary and deployments.

- Files: `stage-3/server.py` (`do_GET` query parsing, historical state reconstruction,
  exposure/summary/deployment serializers).
- Changes: Implement D6 validation and precedence, D7/D8 historical reconstruction and
  response fields, including floor/upper bounds, 422 for malformed/out-of-range/
  duplicate `as_of`, preservation of filters/order/limit/after/has_more, summary day
  and weights, deployment historical criticality/windows/packages/last_scan_day.
  Prefer a shared `state_at(day)`/historical helper so current reads equal
  `as_of = highest_day`; preserve Stage 2 current behavior when `as_of` is absent.
  (`stage-3.md:64-84`; `stage-1.md:59-90`; `stage-1.md:236-275`)
- Proofs: sequential fixture with releases/advisories/exploits, multiple scans and
  changes, closes/reopens and requirement changes; assert exposures/summary/deployment
  at several `as_of` days including 0, event days, between events and highest day;
  historical version/via/exploited/overdue/summary counts and risk; deployment windows/
  criticality/latest scan/null before first scan; query param precedence (`limit`/
  `after` invalid before `as_of` invalid before unknown deployment 404; unknown/cross-
  team deployment 404; team/ops visibility); floor rejection after legacy import;
  `as_of=highest` equality with no-`as_of` responses; restart persistence.
  (`stage-3.md:64-92`; `stage-1.md:236-275`; `stage-2.md:166-170`)
- Invariant: For every accepted state, historical view at `D` contains only effects of
  requests with `day <= D`; `as_of = highest_day` matches current reads; no historical
  read mutates state.

U5 — Implement Stage 3 plan rule 3/rule 4 and updated starting policy.

- Files: `stage-3/server.py` (plan generator, requirement/slot/eligibility checkers,
  candidate search and caching).
- Changes: Implement D4 rule-3 checker (atomic per-deployment post-state requirements
  clause (a)/(b), slot counting, window/freeze/run/newer/released/non-yanked/
  uniqueness), D5 ranked list, restart-on-add walk with oldest eligible target,
  minimal-cardinality addable closing-set fallback with helper upgrades and
  deterministic tie-break, stop condition, and response order. Keep plans stored per
  day and not mutating deployments; preserve `slots=0`, already_planned, stale_time,
  idempotency and concurrency behavior. (`stage-3.md:43-62`; `stage-3.md:94-110`;
  `stage-2.md:122-164`; `stage-2.md:198-204`)
- Proofs: Spec example (wren libz/api/worker below 1.1 vs libz<1.1; api 2.0 and worker
  2.0; libz 1.1 vs 2.0 breaks worker) with 3 slots yields the 3-upgrade 3-slot plan and
  with 2 slots yields an empty underfilled plan allowed by rule 4; single-upgrade walk
  skips requirement-breaking target and fallback adds minimal helper set then re-walks;
  walk restart picks newly allowed earlier exposure; shared non-plain slot sharing with
  sets; plain slots per deployment; frozen/window/yanked exclusions; no-eligible-target
  passed over; existing Stage 2 plan fixtures still satisfy rule 3/4; quarter-loss
  comparison against updated policy reference; repeated/concurrent plan requests and
  restart persistence; plan request time budget on a representative large fixture.
  (`stage-3.md:43-62`; `stage-3.md:94-110`; `stage-2.md:198-204`)
- Invariant: Every emitted plan satisfies D4 rule 3, takes ≤ `slots` slots, and when
  fewer than `slots` slots are used no addable rule-3 closing set exists for any
  deployment/exposure; a plan never changes deployment scan state.

U6 — Implement Stage 2/Stage 1 import compatibility and native Stage 3 transfer.

- Files: `stage-3/server.py` (`export_state`, `import_state`, legacy mappers, floor
  handling).
- Changes: Implement D9/D10: accept native `exposure-stage3` v3 (requires, exposure
  intervals, floor), exact `exposure-stage2` v2 (`requires=[]`, preserve ecosystems and
  all quarter state/freezes/plans/yanks/tokens/idempotency, open exposure intervals,
  floor = imported highest accepted day), and `exposure-stage1` v1 (`plain`, empty
  requires, floor); validate structure/HMAC before transaction, map/insert all rows
  atomically, preserve idempotency response bytes verbatim, persist floor, reject any
  malformed/foreign/tampered document `422` without state change. Native export
  includes all new columns/history/floor and round-trips exact replay/history behavior.
  (`stage-3.md:86-92`; `stage-1.md:276-299`; `stage-2/server.py:1141-1280`)
- Proofs: Start the unmodified `stage-2/server.py` (sequentially, like Stage 2's
  Stage 1 import test) to produce a genuine Stage 2 export with multiple ecosystems,
  yanks, freezes, plans, exposures and completed responses; import into Stage 3 and
  assert 204, ecosystems preserved, releases `requires == []`, same day plan 409,
  freezes apply, pre-export response replays exact bytes (including release record
  without `requires`), `as_of` below floor 422 and at floor equals current; repeat for
  Stage 1 export regression; native Stage 3 export/import round trip preserves
  requires, closed/open interval history, floor, tokens, retries and `as_of` across
  events; tampered/native-foreign documents 422 with export before/after identical;
  reset clears floor. (`stage-3.md:86-92`; `stage-2/server.py:1141-1280`)
- Invariant: Import is all-or-nothing; committed state, completed responses, history
  and floor survive ungraceful restart; replay never rewrites stored response bytes;
  after legacy import no answer depends on unavailable pre-export history.

U7 — Preserve inherited contracts/dashboard/runtime and deliver Stage 3 artifacts.

- Files: `stage-3/Dockerfile`, `stage-3/RUN.md`, `stage-3/test_stage3.py` (plus
  retained/adapted dashboard/container proof scripts and `stage-3/PROOF.md` if used).
- Changes: Copy the Stage 2 runtime pattern into `stage-3/` (`python:3.12-slim`,
  `/data/exposure.sqlite3`, `PORT`, volume, no external hosts in dashboard, no runtime
  outbound network); carry forward and adapt Stage 1/2 regression coverage to Stage 3
  release records (`requires`) and exposure records (`via`) while keeping old replay
  exact; verify all inherited auth/ownership, strict-body, validation-order,
  idempotency-retry-before-stale, stale-time, dashboard test IDs/first-50/filter/
  invalid-token visibility, same-origin assets, health, concurrency and persistence.
  (`stage-1.md:34-57`; `stage-1.md:59-299`; `stage-2.md:1-204`;
  `stage-2/server.py:545-608`)
- Proofs: Full `test_stage3.py` includes adapted Stage 1/2 regression tests and new
  Stage 3 unit/integration tests; `stage-3/Dockerfile` builds; `stage-3/RUN.md` commands
  start with `PORT` and persistent volume; `--network none` container health within
  60s; 50 in-flight requests; dashboard browser proof (adapted) passes; abrupt restart
  preserves state, idempotent bytes, interval history and `as_of` results; `git diff
  --check` clean and changed paths only under `stage-3/`. (`stage-1.md:34-57`;
  `stage-2/PROOF.md`)
- Invariant: All inherited HTTP contracts and runtime constraints remain intact;
  dashboard exposes no fleet data before authorized open and never loads external
  resources; service behavior never depends on host clock or outbound services.

### Dependency order

U1 precedes U2–U6. U2 precedes U3 and U5. U3 precedes U4 and U6/U5 where historical
`via` and requirement evaluation are shared. U4 precedes U6's history round-trip proof.
U5 depends on U1, U2 and U3's requirement semantics; U4 is independent of plan
generation except shared release/version helpers. U6 depends on U1–U4. U7 integrates
and verifies after U1–U6. Since all units edit `stage-3/server.py`, coordinate edits
sequentially or partition functions explicitly; only non-overlapping test/artifact work
may proceed concurrently.

## Final gate

- `python3 -m py_compile stage-3/server.py stage-3/test_stage3.py` (and any proof
  scripts under `stage-3/`).
- `python3 -m unittest discover -s stage-3 -p 'test_*.py' -v` passes the inherited
  Stage 1/2 regression contract and all Stage 3 proofs above, including release
  `requires`, `via`, `as_of` history/validation/floor, rule 3/4 plan sets and policy,
  Stage 2/1 import replay/history, and native export round trip.
- `docker build -t exposure-stage3 stage-3` succeeds; exact `stage-3/RUN.md` commands
  start the service with `PORT` and persistent storage; with container networking
  disabled `/health` is 200 within 60 s; 50 in-flight requests pass; dashboard loads no
  external host; abrupt container restart on the same volume preserves state, exact
  retry bytes, interval history and `as_of` results.
- `git diff --check` passes and every changed/added path is under `stage-3/`; report the
  exact implementation verification commit to Delivery Manager.

## Unverified

- This plan has not yet been implemented or independently reviewed (Plan Reviewer is
  bypassed by direction); none of the proofs above have run yet.
- D5's minimal-set search worst-case behavior is not yet measured against the 1-second
  plan timeout; implement caching/pruning and measure on a representative dataset.
- D6/D8 assume Stage 2's path-id-before-query ordering extends to
  `GET /deployments/{id}?as_of=...` and that Stage 2's response for unrelated query
  parameters on `/summary` stays unchanged; both preserve existing Stage 1/2 behavior
  unless a harness check demonstrates otherwise.
- D9 applies the legacy import `as_of` floor to Stage 1 exports as well as Stage 2
  exports because both lack closed-interval history; only the Stage 2 case is stated
  explicitly in `stage-3.md:86-92`.
- In-place SQLite migration from Stage 1/2 databases remains out of scope, following
  Stage 2's precedent; state transfer is by export/import (`stage-2/PLAN.md:18-27`).
