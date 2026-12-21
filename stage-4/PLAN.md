# Plan — Exposure Stage 4: revisions, late scans and accepted risk

## Scope

DW1. Preserve every Stage 1, Stage 2 and Stage 3 HTTP, persistence, idempotency,
security, dashboard, offline and runtime requirement, and implement all Stage 4
behavior in `stage-4/` only. (`stage-4.md:1-11`; `stage-3.md:1-9`;
`stage-2.md:1-204`; `stage-1.md:1-314`)

DW2. Add advisory amendments and withdrawals, including the new idempotent endpoints,
current-record fields `amended_day` and `withdrawn_day`, and `409 withdrawn` behavior.
(`stage-4.md:13-31`)

DW3. Add late-discovered exploit flags with optional `since`, including body
validation, `409 before_publication`, and `exploited_day = since` semantics.
(`stage-4.md:33-44`)

DW4. Restate rule 2, §9 exposures and rule 5 by moment: deployments run their last scan
up to a moment, advisories have the ranges/severity of their last amendment up to a
moment and cover nothing before publication or after withdrawal, exposure intervals
open/close at transition moments, and `fix_by` uses the advisory severity on the day
read. (`stage-4.md:46-63`; `stage-1.md:20-28`; `stage-1.md:236-275`)

DW5. Support late scans up to 14 days behind the highest accepted day, multiple scans
on a day and scan moments, current/historical deployment and exposure consequences,
and `last_scan_day` as the highest scan day. (`stage-4.md:65-70`; `stage-1.md:195-218`)

DW6. Add `known` with `as_of` for `GET /exposures` and `GET /summary`, including
validation precedence, snapshot cutoff before the first accepted request with day
greater than `known`, imported floors, and historical reconstruction under that
snapshot. (`stage-4.md:72-78`; `stage-4.md:103-110`)

DW7. Add `POST /acceptances` and acceptance semantics: `accepted_until`, accepted
days not overdue and weight 0, exclusion from rule 4 and the starting policy, and
team/ops ownership and `409 not_exposed` rules. (`stage-4.md:80-96`;
`stage-4.md:112-114`)

DW8. Model failed plan upgrades without assuming plan execution: only scans change
what a deployment runs, and scanner reports occur only when something changes.
(`stage-4.md:98-101`; `stage-1.md:195-218`)

DW9. Continue accepting Stage 3 exports exactly (and inherited Stage 1/2 exports),
with exact replay of pre-export completed responses and the new import floors, plus a
native Stage 4 export/import format for full Stage 4 state. (`stage-4.md:103-110`;
`stage-3.md:86-92`; `stage-1.md:276-299`)

DW10. Deliver `stage-4/server.py`, `stage-4/Dockerfile`, `stage-4/RUN.md`,
repeatable tests and proof artifacts under `stage-4/`; retain Stage 1-3 contracts and
dashboard behavior, `PORT`, offline `/health`, concurrency and ungraceful-restart
persistence. (`stage-1.md:34-57`; `stage-2.md:173-196`; user/task brief)

## Out of scope

- Editing `stage-1/`, `stage-2/` or `stage-3/`; they are read-only compatibility
  baselines.
- Implementing service code during this planning gate, pushing, opening a PR or
  merging. Only `stage-4/PLAN.md` is written and committed.
- In-place SQLite migration from an existing Stage 1/2/3 database file. State moves
  by export/import; Stage 4 creates its schema in `/data` on first start.
- New dashboard requirements, new read endpoints for acceptances or amendment
  history, or changing the inherited dashboard test IDs/visibility rules.
- Automatically carrying out plans, upgrades, scans or notifications; the service
  still only plans and reports.

## Findings

F1. Stage 3 stores advisories as one row `(advisory_id, ecosystem, package, ranges,
severity, likelihood, published_day, exploited_day)` and serializes it through
`Handler.advisory` without `amended_day`/`withdrawn_day`. `POST
/advisories/{id}/exploited` accepts only `{"day"}` after path-id existence, stale-time,
and `already_exploited` checks; there are no amendment/withdrawal endpoints or
advisory lifecycle history. (`stage-3/server.py:323-327`; `stage-3/server.py:1157-1172`;
`stage-3/server.py:1727-1730`; `stage-4.md:13-44`)

F2. `reconcile_exposures` computes one current holding set from current deployment rows
and current advisory rows, closes or inserts interval rows at the request day, and
writes `fix_by` once when opening an interval using the severity then in force. It has
no ordered moments, no amendment/withdrawal transitions, no severity re-evaluation on
later reads, and no retroactive late-scan rebuild. The interval table and partial
unique open-row index remain a useful base, but `fix_by` must become a read-time
computation and interval transitions must follow moments. (`stage-3/server.py:331-337`;
`stage-3/server.py:454-485`; `stage-4.md:46-63`)

F3. The `scans` table has primary key `(deployment_id, day)` and `POST
/deployments/{id}/scans` rejects every `day < highest_day`, replaces the deployment's
current packages/last_scan_day wholesale, and records one scan row per day. Stage 4
needs scan events with acceptance order (multiple scans on a day), the 14-day late
window plus import scan floor, `last_scan_day` as the highest scan day, and
`last scan up to a moment` semantics. The `changes` table also keys by
`(deployment_id, day)`, preventing two accepted changes on the same day despite
moment ordering by acceptance. (`stage-3/server.py:328-334`;
`stage-3/server.py:1173-1208`; `stage-3/server.py:552-581`; `stage-4.md:46-78`)

F4. There is no accepted-request sequence or request log. Idempotency stores only
caller/key/path/body/status/response; `highest_day` is the only ordering metadata.
`known` requires the total acceptance order of all accepted state-changing requests
so the cutoff (first accepted request with `day > known`) can be found and late scans
accepted after that cutoff can be excluded. (`stage-3/server.py:341-342`;
`stage-3/server.py:417-441`; `stage-4.md:72-78`)

F5. `GET /exposures` and `GET /summary` share `parse_as_of` and `reconstruct`/
`open_intervals_at`; they read the materialized open interval rows and the stored
`fix_by`, use current advisory severity, have no acceptance fields, and do not accept
`known`. `/exposures` validates unknown keys before `as_of`; `/summary` validates
`as_of` only. Stage 4 must add `known` validation after `as_of`, snapshot filtering,
moment-aware historical state, dynamic severity/`fix_by`, and acceptance fields.
(`stage-3/server.py:552-601`; `stage-3/server.py:622-778`; `stage-4.md:59-78`;
`stage-4.md:92-96`)

F6. `make_plan` selects `exposures WHERE closed_day IS NULL`, reads the stored
`fix_by`, uses current advisory severity, and does not know about acceptances. Rule 4
and the starting policy must omit exposures accepted on the plan day, use dynamic
severity/`fix_by` and current moment intervals, and retain Stage 3 rule 3/4 with
requirements, shared slots, windows, freezes and yanks. Plans already do not mutate
deployment state, which is the basis for failed-upgrade semantics.
(`stage-3/server.py:1322-1725`; `stage-3/server.py:1302-1320`; `stage-4.md:92-101`;
`stage-4.md:112-114`)

F7. Stage 3 export is `exposure-stage3` v3 with `STAGE3_SECRET`, `validate_stage3_state`
and `import_stage3`; it stores advisories without amendment/withdrawal fields,
exposures with `fix_by`, and meta `as_of_floor`. Stage 4 must keep accepting exact
Stage 3/2/1 documents while adding a native Stage 4 document carrying acceptance
order, advisory lifecycle events, scan events, acceptances, interval history and the
new floors, and must preserve stored idempotency response bytes verbatim.
(`stage-3/server.py:1141-1280`; `stage-3/server.py:1835-2380`; `stage-4.md:103-110`)

F8. Stage 3 already provides the delivery pattern: standard-library Python threaded
HTTP service, SQLite durable store in `/data/exposure.sqlite3`, `PORT`, dashboard page
with inherited `data-testid` attributes, `Dockerfile`, `RUN.md`, `test_stage3.py` and
proof scripts. Stage 4 should copy this pattern into `stage-4/`, adapt release/
advisory/exposure expectations to Stage 4 record shapes, and add the new proofs.
(`stage-3/Dockerfile`; `stage-3/RUN.md`; `stage-3/PROOF.md`;
`stage-3/test_stage3.py`; `stage-3/server.py:779-846`; `stage-2.md:173-196`)

## Decisions

D1 — Directed: Work only in `/Users/m1/exposure-factory-stage4` on branch
`exposure-stage4` based at `e6e698117788848b9b51d6c816cfd00103d17816`. Write only
`stage-4/PLAN.md`; do not modify `stage-1/`, `stage-2/` or `stage-3/`, implement code,
push, open a PR or merge. Commit the plan, verify only `stage-4/PLAN.md` changed
relative to the base, and report the exact plan commit hash and clean status to
Delivery Manager for direct approval (Plan Reviewer is bypassed). (Task brief;
measured repository state.)

D2 — Settled (advisory records and lifecycle endpoints):
- Advisory record shape is `advisory_id`, `ecosystem`, `package`, current `ranges`,
  current `severity`, `likelihood`, `published_day`, `exploited_day`,
  `amended_day` (`null` or day of the last accepted amendment), and `withdrawn_day`
  (`null` or withdrawal day). This shape is used by new `POST /advisories`, `GET
  /advisories/{id}`, and the amendment/withdrawal/exploited responses. Legacy stored
  idempotency responses replay their original bytes without added fields; imported
  Stage 1/2/3 advisories start with `amended_day = null`, `withdrawn_day = null`.
- `POST /advisories/{advisory_id}/amendments` (feed) accepts exactly one of
  `{day,ranges}`, `{day,severity}`, `{day,ranges,severity}`. `day` is an integer >= 0.
  `ranges`, when present, is a list of 1..10 objects each with exactly
  `{introduced,fixed}`, each bound null or a valid version of the advisory's
  ecosystem (<=64 chars), with both bounds ordered strictly `introduced < fixed` in
  that ecosystem; it replaces the current ranges wholesale. `severity`, when present,
  is an integer 0..100. Omitted fields keep their previous values. Any other key,
  missing required key, wrong type, bad bound/order, or neither `ranges` nor
  `severity` is `422 validation_failed`. Validation uses the advisory's stored
  ecosystem and runs in the body-validation phase before idempotency replay.
- `POST /advisories/{advisory_id}/withdrawal` (feed) accepts exactly `{day}` with
  integer `day >= 0`; anything else is `422 validation_failed`.
- Unknown advisory path id is `404 not_found` in the path-id phase before body
  validation (extend `path_id_error` for `/amendments` and `/withdrawal`). Both
  endpoints require an `Idempotency-Key` as in §12. After idempotency replay and
  `stale_time` (`day < highest_day` -> `409 stale_time` for every non-scan request),
  any amendment or withdrawal of a withdrawn advisory is `409 withdrawn`.
- A successful amendment updates `ranges` and/or `severity`, sets `amended_day` to
  the amendment's `day` (even if the values are unchanged), keeps `likelihood` and
  `published_day`, and returns `200 {"advisory": {...}}`; repeated different-key
  amendments before withdrawal are allowed. A successful withdrawal sets
  `withdrawn_day` to its `day`, keeps the current `ranges`/`severity`, and returns
  `200 {"advisory": {...}}`; a second withdrawal is `409 withdrawn`; a withdrawn
  advisory exposes nothing from its withdrawal moment onward.
(`stage-4.md:13-31`; `stage-1.md:59-90`; `stage-1.md:160-193`)

D3 — Settled (late-discovered exploits):
- `POST /advisories/{advisory_id}/exploited` accepts exactly `{day}` or `{day,since}`.
  `day` is integer >=0; `since`, when present, is integer 0 <= `since` <= `day`.
  Any other key/type/range (including null, bool, negative, or `since > day`) is
  `422 validation_failed` in the body phase. The endpoint requires an
  `Idempotency-Key` as in §12.
- Order after path id (404), body (422), idempotency replay and `stale_time` on the
  flag's `day`: withdrawn advisory -> `409 withdrawn`; `since < published_day` ->
  `409 before_publication`; existing `exploited_day` -> `409 already_exploited`.
  Without `since`, `exploited_day = day`; with `since`, `exploited_day = since`.
  Response is `200 {"advisory": {...}}` with the canonical `exploited_day`.
- Exploit flags never change rule 2 or exposure intervals. In a view (current,
  `as_of`, or `known` snapshot), an exposure's `exploited` is true when the
  advisory's `exploited_day` is present in that view and `exploited_day <= day read`.
  A flag request accepted after a `known` cutoff is excluded from that snapshot even
  if its `since` is <= `as_of`. (`stage-4.md:33-44`; `stage-1.md:160-193`;
  `stage-4.md:72-78`)

D4 — Settled (moments, accepted-request order, scans, changes):
- Every accepted state-changing request (any successful `200`/`201` mutation:
  releases, advisories, amendments, withdrawals, exploited flags, yanks, scans,
  changes, tokens, freezes, plans, acceptances) receives a monotonically increasing
  database sequence `seq` in the same transaction as its state change, and appends
  `(seq, day)` to a persisted `request_log`. Refused requests, idempotent replays,
  reads, resets and imports do not append accepted-request entries (reset wipes the
  log/seq and starts fresh; import restores/synthesizes the imported baseline).
  Moments are ordered lexicographically by `(day, seq)`. `highest_day` still rises
  only with accepted responses, as `max(highest_day, day)`.
- Scans are stored as event rows `(id, deployment_id, day, seq, packages)` and may
  repeat on the same day. A deployment runs, at a moment, the packages of its scan
  with the greatest `(day, seq)` at or before that moment; for an end-of-day read at
  `D`, that is the greatest `(day, seq)` with `day <= D` among the view's included
  scans. Current deployment packages come from the latest such scan over all accepted
  scans, or `[]` if none. `last_scan_day` is the highest `day` among the deployment's
  scans in the view (`null` when none); this equals the latest scan's day.
- Changes are stored as event rows with `seq` as well as `day`, allowing multiple
  same-day changes; they apply in `(day, seq)` order and the last accepted assignment
  of `criticality`/`windows` at or before the day read wins. `deployments` retains
  the current denormalized record (derived from the latest scan and changing fields)
  for response compatibility and quick reads.
- `POST /deployments/{id}/scans`: existing scanner auth, path deployment 404, body
  validation (exact keys, package/ecosystem/version validity, no duplicate package
  identity), idempotency key/replay order are preserved. Its `stale_time` rule is:
  reject with `409 stale_time` when `day < scan_floor` or `day < highest_day - 14`
  (equivalently allow `day >= max(0, scan_floor, highest_day - 14)`). Every other
  request keeps §3's `day < highest_day` rule. After stale check, validate every
  reported package/version is a released version semantically (yanked releases are
  allowed) or return `409 unknown_release`.
- An accepted scan inserts its event row and request-log entry, raises
  `highest_day` if its day is higher, updates the deployment's current packages if
  its `(day, seq)` is the new latest scan and `last_scan_day` to the max scan day,
  and performs exposure transitions as in D5. Its response is the current deployment
  record at the end of all accepted events: a late scan dated before a later scan of
  the same deployment changes what it runs only until that later scan, so the
  response shows the latest scan's packages and `last_scan_day` (which may not be the
  just-posted scan); a same-day scan accepted later is the new latest and is shown.
  (`stage-4.md:46-78`; `stage-1.md:59-90`; `stage-1.md:195-218`)

D5 — Settled (moment-based exposure intervals and read-time fields):
- Store exposure intervals per `(deployment_id, advisory_id)` with `opened_day` and
  nullable `closed_day` (closed intervals are retained). At most one open interval
  exists per pair. Status rule 2 is evaluated at each moment from the deployment's
  running packages and the advisory's state at that moment: publication event
  occurred, no withdrawal event at/before the moment, and running version inside the
  ranges of the latest amendment at/before the moment (or published ranges).
  Transitions in `(day, seq)` order: false -> true inserts a new interval with
  `opened_day = event day`; true -> false sets `closed_day = event day`; true -> true
  keeps the same interval and `opened_day`. Same-day close/reopen at different
  moments creates distinct intervals with day-granularity endpoints; at end of day
  `D`, an exposure is open iff `opened_day <= D` and (`closed_day IS NULL` or
  `closed_day > D`), which excludes a same-day closed interval and includes a
  same-day reopened interval.
- Advisory publication, amendment and withdrawal events all occur at
  `day >= highest_day` and therefore at the newest moment. Publication opens
  intervals for currently running deployments whose version is in published ranges;
  amendment compares holding under the previous ranges vs the new ranges at the new
  moment (closing, opening, or continuing intervals for deployments running that
  package); withdrawal closes all open intervals of that advisory at the withdrawal
  day. Exploit flags do not affect intervals. A normal scan at `day >= highest_day`
  is the newest moment and transitions that deployment's intervals between the old
  and new package sets. A late scan with `day < highest_day` is inserted into the
  past; rebuild that deployment's intervals from its full scan-event list and the
  lifecycle events of advisories matching packages it has ever run, ordered by
  `(day, seq)`, then replace its interval rows. This rebuild is deterministic and
  keeps historical `opened_day` values.
- Exposure records on reads include `deployment_id`, `advisory_id`, `ecosystem`,
  `package`, `version`, `via`, `opened_day`, `fix_by`, `exploited`, `overdue`, and
  `accepted_until`. `version` is the deployment's running version for the package at
  the day read in the view; `via` is computed from the view's deployment packages and
  release `requires` at the day read using Stage 3 semantics (semantic release
  lookup, structural requirement graph, top-level reachability, sorted/deduplicated).
  `fix_by = opened_day + span(severity at day read)`, where `span` is §9's
  `7` for severity >= 90, `30` for 70..89, `90` for 40..69 and `180` for < 40, and
  severity at day read is the advisory severity from the last amendment at/before the
  day read within the view (or publication severity). `exploited` is as D3;
  `overdue` is false on an accepted day, otherwise `day read > fix_by`;
  `accepted_until` is the highest `until` among acceptances in the view for the same
  deployment/advisory with `from <= day read <= until`, or `null`.
- `GET /exposures` current (no `as_of`) uses day read = highest accepted day and the
  full accepted state; with `as_of = D` (no `known`), it uses day read = D with the
  full accepted state filtered to events/revisions with `day <= D` and shows each day
  as known now, including effects of later-received late scans. The open exposure set
  is evaluated at end of day D; all existing filters, team scoping, ordering
  (`deployment_id` then `advisory_id`), `limit`, `after`, `has_more`, `ecosystem`
  behavior are preserved. `GET /summary` uses the same open set and day read with
  severity at day read; `day` is day read, `open_exposures` counts all open
  exposures, `overdue` excludes accepted-on-day exposures, `exploited_open` counts
  open exposures whose `exploited` is true (including accepted ones), and `risk` is
  the sum of weights `criticality(day read) * severity(day read) * (10 if exploited
  else 1) * (5 if overdue else 1)`, with weight 0 on an accepted day.
- `GET /deployments/{id}` preserves its Stage 3 path/auth/ownership/`as_of`
  validation order; `as_of = D` shows criticality/windows from changes with
  `day <= D` in `(day, seq)` order, packages from the latest included scan with
  `day <= D`, and that scan's day as `last_scan_day` (null if none). Current reads
  use the full accepted state at highest accepted day. (`stage-4.md:46-70`;
  `stage-3.md:64-84`; `stage-1.md:236-275`; `stage-2.md:38-164`)

D6 — Settled (`known` validation and snapshot reconstruction):
- `GET /exposures` adds `known` to its allowed query keys. Keep the existing
  validation order: unknown key, duplicate query values, `ecosystem`, `deployment_id`
  syntax, `limit`, `after`, then `as_of` (canonical integer 0..highest accepted day,
  >= `as_of_floor`), then `known`, then deployment existence/ownership 404. For
  `GET /summary`, validate `as_of` then `known`, preserving Stage 2/3 handling of
  unrelated query keys. `known` must be a canonical non-negative decimal integer
  string; it is only valid together with `as_of`; it must satisfy
  `as_of <= known <= highest accepted day` and `known >= known_floor` (persisted
  import floor, default 0). Any duplicate key, malformed value, missing `as_of`,
  out-of-range value, or unknown below the floor is `422 validation_failed`, checked
  after `as_of`. `GET /deployments/{id}` does not gain `known`; it keeps Stage 3
  query handling (unrecognized query keys are ignored as before).
- For a valid `known = K`, compute
  `cutoff_seq = min(seq in request_log where day > K)`, or infinity when none exists.
  A view includes exactly the accepted state-changing requests with `seq < cutoff_seq`
  (the requests accepted before the first accepted request with `day > K`). Every
  such request has `day <= K`. Then answer `as_of = D` as follows:
  - deployment state uses included scans/changes with `day <= D`, ordered/selected by
    `(day, seq)`;
  - advisory state uses included publish/amend/withdraw events with `day <= D`;
    included exploit flags contribute their `exploited_day` independent of flag day
    for the `exploited_day <= D` test; advisories not published by D or withdrawn by
    D are inactive/closed;
  - acceptances count only when included (`seq < cutoff_seq`) and covering D;
  - exposure openness, intervals and `opened_day` are reconstructed under these
    filtered moments (late scans accepted after the cutoff are excluded), and
    `version`/`via`/criticality/severity/`fix_by`/overdue/risk all use the filtered
    view at day D.
  With no accepted request having `day > K`, all accepted requests are included, so
  `known = highest accepted day` matches the no-`known` `as_of = highest` view when
  `as_of = highest`. Known reads never mutate state. (`stage-4.md:72-78`;
  `stage-4.md:103-110`; `stage-3.md:64-84`)

D7 — Settled (acceptances):
- `POST /acceptances` allows team callers (own deployments) and ops. Body keys are
  exactly `{deployment_id, advisory_id, until, day}`; ids must match `ID_RE`; `day`
  and `until` must be integers with `day >= 0` and `until >= day`; otherwise
  `422 validation_failed` in the body phase. It requires an `Idempotency-Key` 1..200
  chars as in §12. After body validation, key-format/replay, and `stale_time`
  (`day < highest_day` -> `409 stale_time`), resolve state: unknown deployment or a
  team's request for another team's deployment is `404 not_found`; an unknown
  advisory, withdrawn advisory, or any advisory to which the deployment has no open
  exposure at the request day (all accepted events have day <= highest_day <= day, so
  this is the current moment's open interval set) is `409 not_exposed`.
- Accepted acceptance rows store `(deployment_id, advisory_id, "from"=day, until,
  seq)` and append to `request_log`; `highest_day` rises to `max(highest_day, day)`.
  Response is `201 {"acceptance": {"deployment_id": ..., "advisory_id": ...,
  "from": day, "until": until}}`, saved for idempotent replay. Multiple different-key
  acceptances may overlap for the same pair; there is no deletion endpoint and no GET
  endpoint. `from` is always the request's `day`.
- An exposure is accepted on day `d` when an acceptance in the view has the same
  deployment/advisory with `from <= d <= until`. `accepted_until` is the highest
  `until` among covering acceptances or `null`. On an accepted day, the exposure is
  not `overdue` and its weight is 0; it remains in `open_exposures`, its row remains
  in `GET /exposures`, its `exploited_open` status is unchanged, and rule 4 and the
  starting policy leave it off the plan candidate list as D8 states.
(`stage-4.md:80-96`; `stage-4.md:112-114`; `stage-1.md:59-90`)

D8 — Settled (plans, accepted risk, failed upgrades):
- Rule 3 and rule 4 retain all Stage 3 semantics (atomic per-deployment post-upgrade
  requirement clauses, shared slot counting for non-plain packages, windows/freezes/
  yanks, at most one upgrade per deployment/package, release spelling, valid target
  versions). Rule 4's counted open exposures are the open exposures at the plan day
  on eligible deployments excluding every exposure accepted on the plan day; a plan
  using fewer than `slots` slots is valid when no addable rule-3 closing set exists
  for any counted exposure.
- The starting policy is the Stage 3 algorithm with the ranked candidate list
  omitting every open exposure accepted on the plan's day (in addition to existing
  window/freeze/no-closer exclusions). Ranking uses weight on the plan day with
  dynamic severity/`fix_by` (accepted exposures would have weight 0), exploited if
  `exploited_day <= plan day`, criticality/windows at plan day, current advisory
  ranges/severity, yanks and requirements; the walk/re-walk/minimal-closing-set
  fallback, tie-breaks and response order remain Stage 3. Plan generation uses the
  moment-based open intervals (all accepted events have day <= highest_day <= plan
  day) and never mutates deployment or exposure state. Plan storage and
  `already_planned`, stale-time, idempotency and `slots=0` behavior are unchanged.
- Failed upgrades: there is no endpoint or state change for carrying out or failing a
  plan upgrade. The service never applies plans; only scans change running packages.
  If a team fails an upgrade, no scan or an unchanged scan reports the old packages,
  so exposures/interval history remain unchanged; partial upgrades of a shared slot
  appear only through each deployment's own scan. A later plan recalculates from the
  actual scanned state and can propose the still-needed upgrade again (subject to
  one plan per day). A scan reporting the same packages it already runs is accepted
  normally and causes no exposure transition; scanner reports are the only mutation
  path for running packages. (`stage-4.md:92-114`; `stage-3.md:43-62`;
  `stage-3.md:94-110`; `stage-1.md:195-218`; `stage-1.md:240-275`)

D9 — Settled (import/export compatibility and floors):
- Keep accepting the exact Stage 3 `exposure-stage3` v3 document (validated by the
  Stage 3 state validator and `STAGE3_SECRET` HMAC), plus inherited exact Stage 2
  `exposure-stage2` v2 and Stage 1 `exposure-stage1` v1 documents. All validation
  and integrity checks run before mutation; any malformed, foreign or tampered
  document is `422 validation_failed` with state unchanged (export before/after
  byte-identical).
- Stage 3 import maps advisories to current `ranges`/`severity` with `amended_day =
  null`, `withdrawn_day = null`, preserves `exploited_day`, releases (`requires`,
  ecosystems, yanks), scans, changes, exposure intervals (`opened_day`/`closed_day`;
  stored `fix_by` is ignored for reads because fix_by is recomputed), plans, freezes,
  tokens/teams/deployments, token history, idempotency response bytes and imported
  `as_of_floor`, and synthesizes ordered baseline scan/change/advisory-publication
  events with sequence numbers so current and future computations work. Set
  `scan_floor = H` and `known_floor = H`, where `H` is the imported highest accepted
  day recorded by the document (from `meta.highest_day`, not from `fix_by`, freeze
  `until` or plan days); `as_of_floor` is the document's persisted floor (or 0).
  After import, a scan dated before `H` is `409 stale_time` even within 14 days, and
  `known` below `H` is `422 validation_failed`; `as_of` floor/inherited bounds stay
  in force. Stage 1/2 imports keep their Stage 3 mappings (`plain`, empty
  `requires`) with `as_of_floor = scan_floor = known_floor = H`.
- Legacy imports have no Stage 4 acceptance/amendment history; known queries are
  limited to `known >= H`. For a Stage 3 import, `as_of` below `H` remains allowed
  when its preserved `as_of_floor` permits it (historical reconstruction from
  imported scan/change/exposure/advisory rows); post-import events all have day >= H
  so they cannot alter imported days below `H`.
- Native Stage 4 export is `{"format":"exposure-stage4","version":4,"state":...,
  "integrity":...}` signed with `STAGE4_SECRET` over canonical state. It includes
  all inherited tables plus `amended_day`/`withdrawn_day` advisory current fields,
  advisory lifecycle events (publish/amend/withdraw/exploit), scan events with `seq`
  and multiple same-day rows, change events with `seq`, acceptances with `seq`, open
  and closed exposure intervals, request log/seq counters, and persisted
  `as_of_floor`/`known_floor`/`scan_floor`. Import validates structure/types/floor
  consistency and HMAC before transaction, replaces all state atomically, preserves
  idempotency raw response text/status, and round-trips amendments, withdrawals,
  late `since`, acceptances, late scans, `known`/`as_of`, retries and floors exactly.
  Reset clears every new table, event log, counters and floors (all floors 0,
  highest day 0). (`stage-4.md:103-110`; `stage-3.md:86-92`;
  `stage-3/server.py:1141-1280`; `stage-3/server.py:1835-2380`)

D10 — Settled (runtime, concurrency, performance, artifacts):
- Keep the standard-library threaded Python HTTP server and SQLite store at
  `/data/exposure.sqlite3` with `FULL` synchronous and busy timeout. Assign `seq`,
  event rows, interval changes and idempotency response in one transaction and commit
  before responding; serialize mutations as needed with immediate transactions.
  Add indexes for scan events `(deployment_id, day, seq)`, advisory events
  `(advisory_id, day, seq)`/`(day, seq)`, changes `(deployment_id, day, seq)`,
  acceptances `(deployment_id, advisory_id)`, request log `(day, seq)` and interval
  lookups. Normal mutations update transitions incrementally; only a late scan
  rebuilds one deployment's intervals; `known` snapshot reconstruction filters the
  bounded persisted history and caches per request (preloaded release/version/
  requirement, scan/change, advisory-event and acceptance indexes) so the 1-second
  request budget remains achievable at the stated data volume.
- Keep the inherited dashboard page/test IDs, same-origin-only assets, `/health`,
  `PORT`, no runtime outbound network, 50 in-flight requests, 10-second import/reset
  allowance and ungraceful restart persistence (including new tables, response
  bytes, floors and sequence/log state). Copy/adapt `stage-3/Dockerfile`,
  `stage-3/RUN.md`, `stage-3/PROOF.md` and proof scripts into `stage-4/` for the
  Stage 4 image/service/volume, and carry forward the inherited test contract plus
  Stage 4 tests. (`stage-1.md:34-57`; `stage-2.md:173-196`; `stage-3/RUN.md`;
  `stage-3/Dockerfile`)

## Units

U1 — Add event/snapshot schema, sequence ledger, floors and reset/persistence.

- Files: `stage-4/server.py` (schema, DB helpers, meta/floors, reset, current-state
  derivation).
- Changes: Add request sequence/log persistence; replace scans PK with scan-event
  rows carrying `seq` (allowing multiple same-day scans); make changes event rows
  with `seq`; add advisory lifecycle history table (publish/amend/withdraw/exploit
  events with day/seq/ranges/severity/withdrawn/exploited_day), acceptances table,
  exposure interval columns allowing opened/closed days without stored read-time
  `fix_by` dependence, and persisted `as_of_floor`/`known_floor`/`scan_floor`;
  clear/reinitialize all new state on reset; update deployment current derivation.
  Keep all inherited tables/fields and exact stored response columns.
  (`stage-4.md:46-100`; `stage-1.md:43-57`)
- Proofs: reset yields highest day 0, empty log/events/acceptances/intervals and zero
  floors; accepted mutations get strictly increasing seq across all endpoints;
  same-day scans/changes preserve both events and latest `(day,seq)` wins; restart
  preserves events, seq counters, floors and intervals; legacy state import seeds
  baseline events. (`stage-4.md:65-70`; `stage-1.md:43-57`)
- Invariant: `seq` is unique/monotonic for accepted requests only; every successful
  mutation and its response/idempotency entry commit atomically; no reset/import path
  leaves stale rows from a previous state.

U2 — Implement advisory amendments, withdrawals and current advisory records.

- Files: `stage-4/server.py` (body validation/routing, path-id handling, dispatch,
  advisory serialization, lifecycle event insertion, interval transitions).
- Changes: Implement D2 endpoints, exact key/ranges/severity/ecosystem validation
  before idempotency replay, path existence check, idempotency/stale/withdrawn
  ordering, record fields `amended_day`/`withdrawn_day` for all new/current
  responses, advisory lifecycle history insertion, and interval open/close/keep
  transitions for amendment/publication/withdrawal at their moments. Keep stored old
  response bytes unchanged. (`stage-4.md:13-31`)
- Proofs: valid range-only and severity-only and both amendments update current
  record/amended_day; invalid ranges/bounds/extra keys/wrong severity 422; unknown
  advisory 404; withdrawn amendment/withdrawal 409; stale 409; idempotent replay and
  key reuse exact; two amendments same day ordered by acceptance; range narrowing
  closes open exposure at amendment day while version inside/outside cases work;
  broadening opens new exposure; withdrawal closes all open exposures and leaves
  historical as_of before withdrawal intact; GET/POST advisory records always carry
  new fields; legacy imports show null amendment/withdrawal days. (`stage-4.md:13-31`;
  `stage-4.md:46-63`)
- Invariant: Advisory state changes only through accepted lifecycle events; current
  record reflects the latest accepted event; withdrawn advisories have no open
  intervals and reject amend/withdraw/flag with `409 withdrawn`.

U3 — Implement late exploit `since`, `before_publication` and viewed exploitation.

- Files: `stage-4/server.py` (exploited validation/dispatch, advisory state/event,
  exposure/summary exploitation tests).
- Changes: Accept `{day}` or `{day,since}` (D3 body validation), enforce ordering
  `withdrawn -> before_publication -> already_exploited` after stale, store
  `exploited_day = since` or `day`, record exploit event with seq/day, and make
  `exploited` in current/as_of/known views depend on included flags and
  `exploited_day <= day read`; update weight multiplier 10 only when exploited.
  (`stage-4.md:33-44`; `stage-4.md:92-96`)
- Proofs: `since` in range accepted and response `exploited_day` = since; `since`
  negative/non-int/>day/null/extra key 422; `since < published_day` 409; flag on
  withdrawn 409; second flag 409; stale flag 409; flag without since sets day;
  retrospective `as_of` between `since` and flag day shows exploited true when flag
  accepted, false before `since`; `known` cutoff before flag excludes it even when
  `since <= as_of`; export/import preserves flag/since behavior. (`stage-4.md:33-44`;
  `stage-4.md:72-78`)

U4 — Rebuild moment-based exposures, late scans and reads (`exposures`, `summary`,
`deployments`).

- Files: `stage-4/server.py` (scan dispatch/validation, transition engine, late-scan
  rebuild, GET read paths, exposure/summary/deployment serializers).
- Changes: Implement D4/D5: scan stale rule (`max(0, scan_floor, highest-14)`),
  multiple same-day scans, current/last-scan derivation and responses, late-scan
  per-deployment interval rebuild; ordered advisory/scan transitions; dynamic
  exposure records with computed severity-based `fix_by`, version/via at day read,
  accepted_until/overdue; as_of historical reconstruction at day resolution with
  late-scan effects; summary counts/risk with severity at day read and accepted
  weight 0; deployment `as_of` criticality/windows/scans/`last_scan_day`. Preserve
  Stage 3 query filters/order/team scoping and validation precedence. Recompute
  intervals for Stage 4 imports and transitions for new events; ignore stored old
  fix_by. (`stage-4.md:46-70`; `stage-3.md:64-84`; `stage-1.md:236-275`)
- Proofs: scan day `highest-14` accepted vs `highest-15` 409; scan day lower than
  later scan changes as_of historical days only until later scan and current/response
  state remains later scan; `last_scan_day` highest scan day; two same-day scans
  accepted order; amendment severity changes fix_by/overdue/weights on later reads
  and historical reads use severity then in effect; range amendment close/reopen
  intervals/opened_day; withdrawal removes open at/after withdrawal day while as_of
  before shows it; version/via update continuously while exposure stays open; summary
  day/counts/risk examples including exploited ×10 and overdue ×5; deployment as_of
  criticality/windows/packages/null last scan; inherited query validation precedence,
  team/ops scoping, order/limit/after/ecosystem/has_more; restart persistence.
  (`stage-4.md:46-70`; `stage-3.md:64-84`; `stage-1.md:236-275`)
- Invariant: Interval open/closed state matches rule 2 across all moments; at day D
  open iff opened_day<=D<closed_day; historical reads never mutate state; current
  views equal full-history reconstruction at highest accepted day; late scan rebuild
  only changes its deployment's intervals.

U5 — Implement `known` query validation and snapshot-aware views.

- Files: `stage-4/server.py` (query parsing on `/exposures` and `/summary`, cutoff
  lookup, snapshot reconstruction helpers using U1/U4 state).
- Changes: Implement D6: add `known` query handling with validation after `as_of`,
  cutoff lookup in `request_log`, filtered views for state/deployment/advisory/
  acceptance/interval reconstruction, applied to exposure and summary responses for
  both team and ops; preserve error precedence and current behavior when `known` is
  absent. (`stage-4.md:72-78`; `stage-4.md:103-110`)
- Proofs: valid `known` with `as_of`; `known` without `as_of`, blank/noncanonical/
  duplicate, below `as_of`, above highest, below import floor all 422 after `as_of`
  checks; cutoff excludes late scan accepted after first request with day > known
  while including late scans accepted before; `known=highest` matches no-known
  current; amend/withdraw/exploit/acceptance changes accepted after cutoff are not
  visible; historical `opened_day`/version/via/fix_by/risk from snapshot; team scoping,
  filters/order/limit/after preserved; imported Stage 3 `known >= H` floor and
  `as_of` floor; restart persistence. (`stage-4.md:72-110`)
- Invariant: A `known` response depends only on accepted requests with `seq <
  cutoff_seq`, and no query path mutates state; cutoff is always the first accepted
  request with day greater than known.

U6 — Implement `POST /acceptances` and accepted-risk effects.

- Files: `stage-4/server.py` (validation, allowed roles, dispatch, acceptance storage,
  exposure serialization/read logic, summary).
- Changes: Implement D7 endpoint/idempotency/ownership/exposure checks and record
  storage with seq; expose `accepted_until` on all exposure records; zero weight and
  suppress overdue on accepted days; preserve counts/semantics; wire acceptances
  into snapshot views and export/import. (`stage-4.md:80-96`; `stage-4.md:103-110`)
- Proofs: team own deployment 201 and response from/until; ops all; team other
  deployment 404; unknown deployment 404; unknown advisory/withdrawn/no-exposure
  deployment 409 not_exposed; body validation/until<day/extra key 422; missing key/
  reuse/replay; stale 409; overlapping acceptances highest accepted_until; accepted
  day exposure not overdue and weight 0 in summary/exposures; after until overdue/
  weight restored; acceptance coverage across days/as_of/known; acceptance hidden by
  known cutoff; dashboard still renders days/fix_by; export/import and restart.
  (`stage-4.md:80-96`; `stage-2.md:173-196`)
- Invariant: An acceptance covers only its deployment/advisory pair and from<=day<=
  until; accepted exposures remain open/counted but are never overdue or weighted
  on covered days; acceptances never alter rule 2 intervals.

U7 — Update plans/policy for dynamic severity, accepted risk and failed upgrades.

- Files: `stage-4/server.py` (`make_plan`, candidate/rule-4/policy helpers, plan
  response/plan storage).
- Changes: Implement D8: use moment open intervals and current advisory severity/
  `fix_by`/weights at plan day; exclude exposures accepted on plan day from rule 4
  counting and starting-policy ranked list; keep Stage 3 rule 3/4/closing-set
  fallback and Stage 2 slot/freeze/yank behavior; ensure plans never mutate
  deployment state and failed/unchanged scans leave state intact. (`stage-4.md:92-114`;
  `stage-3.md:43-62`; `stage-3.md:94-110`)
- Proofs: spec-style plan with accepted exposure on plan day leaves it unplanned and
  allows fewer slots (rule 4 not counting it) while non-accepted exposure still
  forces upgrade/set; accepted exposure with until expiring later becomes eligible on
  later plan day; severity amendment moves fix_by/weight/ranking/rule-4 closure;
  withdrawal removes exposure from plan candidates; late scan changes plan-day open
  set/versions; failed upgrade scenario: plan produced, no/unchanged scan leaves old
  version/exposures/plans state; subsequent day plan still offers upgrade; partial
  shared-slot scan; inherited Stage 3 atomic requirement/shared-slot/fallback cases
  still pass; repeated plan idempotency/409/restart. (`stage-4.md:92-114`;
  `stage-3.md:43-62`; `stage-2.md:122-164`)
- Invariant: Emitted plans satisfy rule 3 and maximal rule-4 over non-accepted
  eligible exposures, and authorization/plan immutability/state non-mutation hold.

U8 — Implement Stage 3 (and Stage 1/2) import compatibility and native Stage 4 transfer.

- Files: `stage-4/server.py` (`export_state`, `import_state`, new validators/mappers,
  floor handling, baseline event synthesis).
- Changes: Implement D9: exact Stage 3 validator/HMAC/import preserving all fields,
  response bytes, advisories/records/intervals/releases/plans/freezes/requires and
  floors (`scan_floor=known_floor=H`, imported `as_of_floor`); keep Stage 2/1 imports
  with Stage 3 mappings and floors; add native `exposure-stage4` v4 export/import
  including new tables/history/acceptances/seqs/floors with integrity and
  all-or-nothing validation; reset clears new state; round-trip exact behavior and
  replay. (`stage-4.md:103-110`; `stage-3.md:86-92`; `stage-1.md:276-299`)
- Proofs: generate genuine Stage 3 export using unmodified `stage-3/server.py`
  (with ecosystems, yanks, freezes, requires, plans, historical as_of/exposures,
  completed idempotent responses), import into Stage 4: 204, advisories show null
  amended/withdrawn, releases requires/yanks/freezes/plans preserved, pre-export
  response replays exact bytes, `known`/scan floors H behavior, as_of floor
  preserved, quarter continues; Stage 2/1 export regressions; malformed/foreign/
  tampered Stage 3/4 documents 422 with export before/after equal; native Stage 4
  round-trip with amendments, withdrawals, late-scans, `known`/`as_of`, acceptances,
  floors, retries, restart; reset clears acceptances/history/floors.
  (`stage-4.md:103-110`; `stage-3.md:86-92`; `stage-3/server.py:1141-1280`)
- Invariant: Import is atomic/validated before mutation; stored idempotency bytes
  never rewritten; legacy imports never answer queries relying on unavailable
  history beyond their floors; native round-trip preserves every observable Stage 4
  behavior.

U9 — Preserve inherited contracts/dashboard/runtime and deliver Stage 4 artifacts.

- Files: `stage-4/Dockerfile`, `stage-4/RUN.md`, `stage-4/test_stage4.py` plus
  retained/adapted proof scripts (`dashboard_browser_proof.py`, restart/load/limits/
  performance proofs, `stage-4/PROOF.md`).
- Changes: Copy Stage 3 runtime/delivery pattern into `stage-4/` (Python slim image,
  `/app/server.py`, `/data` volume, `PORT`, no external dashboard hosts, no runtime
  outbound network); adapt inherited Stage 1-3 regression tests to Stage 4 advisory/
  exposure record fields while keeping old replay exact; add Stage 4 unit/
  integration/browser/restart/concurrency tests and RUN.md commands. (`stage-1.md:34-57`;
  `stage-1.md:59-299`; `stage-2.md:1-204`; `stage-4.md:1-114`)
- Proofs: `test_stage4.py` passes all inherited and new proofs; Docker build works;
  `RUN.md` starts with `PORT` and persistent volume; `--network none` `/health` 200
  within 60 s; 50 in-flight requests; dashboard test IDs/first-50/filter/invalid
  token visibility/same-origin behavior preserved and displays Stage 4 exposure
  fields; abrupt container restart preserves state, intervals, events, floors,
  acceptances, exact retry bytes and known/as_of results; `git diff --check` clean
  and changed paths only under `stage-4/`. (`stage-1.md:34-57`; `stage-2.md:173-196`;
  `stage-3/PROOF.md`)
- Invariant: All inherited HTTP/runtime/dashboard contracts remain intact; service
  behavior depends only on accepted state and never on host clock or network.

### Dependency order

U1 precedes U2–U8 (shared sequence/event schema and current derivation). U2, U3,
U4 and U6 share advisory/scan/interval/exposure read logic and should be integrated
in that order (U4 consumes U2/U3 events and acceptance fields from U6); U5 depends
on U1+U4 (and U6/U2/U3 for snapshot fields). U7 depends on U1, U2/U3 severity/
withdrawal, U4 intervals and U6 acceptances. U8 depends on U1–U7 state shapes and
must be finalized after all new tables/fields exist. U9 integrates and verifies
after all units. Since almost all units edit `stage-4/server.py`, coordinate edits
sequentially by function area; only non-overlapping proof/test/artifact work may
proceed concurrently.

## Final gate

- `python3 -m py_compile stage-4/server.py stage-4/test_stage4.py` (and proof
  scripts under `stage-4/`).
- `python3 -m unittest discover -s stage-4 -p 'test_*.py' -v` passes inherited
  Stage 1-3 regression contracts and all Stage 4 proofs: amendments/withdrawals/
  records, late exploit `since`, moment/late-scan exposures, severity-driven
  `fix_by`, `known` snapshots/floors, acceptances and accepted-risk weights/rule 4,
  failed-upgrade state behavior, Stage 3/2/1 import replay/floors, native Stage 4
  round-trip, reset and restart persistence.
- `docker build -t exposure-stage4 stage-4` succeeds; exact `stage-4/RUN.md`
  commands start the service with `PORT` and persistent storage; with container
  networking disabled `/health` is 200 within 60 s; 50 in-flight requests pass;
  dashboard loads no external host; abrupt container restart on the same volume
  preserves state, intervals/events, acceptances, floors, exact retry bytes and
  `known`/`as_of` results.
- `git diff --check` passes and every changed/added path is under `stage-4/`; report
  the exact implementation verification commit to Delivery Manager.

## Unverified

- This plan has not yet been implemented, tested or independently reviewed (Plan
  Reviewer is bypassed by direction); none of the proofs above have run yet.
- D4/D5/D6 performance for late-scan rebuilds and `known` snapshot reconstruction
  has not yet been measured against the 1-second request budget and 10-second import
  budget at the maximum stated volume; implement indexes/caching/pruning and measure
  with the proof/perf probes.
- D2/D3 error precedence between multiple simultaneous state refusals (for example a
  flag on a withdrawn already-exploited advisory with `since < published_day`) is
  settled in this plan as path -> body -> idempotency -> stale -> withdrawn ->
  before_publication -> already_exploited; if the harness demonstrates a different
  expected precedence, adjust while preserving §4's order.
- D4 response semantics for a late scan whose day is before an existing later scan
  (returning the current latest-scan deployment record rather than echoing the late
  scan as current) and D6 `known` behavior on `GET /deployments/{id}` (not added;
  existing query handling preserved) follow the stage-4 wording as interpreted here
  and should be checked by the implementation tests.
- D6/D9 assume the Stage 3 export's `meta.highest_day` is the "highest `day` the
  document records" for the new scan/known floors and that imported `as_of_floor`
  remains authoritative for `as_of`; this matches Stage 3's plan precedent and must
  be confirmed with a genuine Stage 3 export test.
- In-place SQLite migration from a Stage 1-3 database file remains out of scope,
  following Stage 2/3 precedent; state transfer is export/import.
