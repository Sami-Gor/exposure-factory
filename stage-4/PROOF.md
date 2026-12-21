# Stage 4 coverage and proof evidence

Run from the repository root on branch `exposure-stage4`, based on
`e6e698117788848b9b51d6c816cfd00103d17816` with `stage-3/` as the unchanged
baseline. All changes are under `stage-4/`.

## Compile, tests and whitespace

```sh
python3 -m py_compile stage-4/server.py stage-4/test_stage4.py \
  stage-4/dashboard_browser_proof.py stage-4/load_probe.py \
  stage-4/container_limits_probe.py stage-4/restart_inside_probe.py \
  stage-4/restart_persistence_proof.py stage-4/plan_performance_probe.py \
  stage-4/history_performance_probe.py
python3 -m unittest discover -s stage-4 -p 'test_*.py' -v
git diff --check
```

Observed: `py_compile` passed, `git diff --check` clean, and the suite passed all **34 tests**
(26 adapted Stage 1–3 regression tests plus 8 Stage 4 tests) in about 22.5 seconds.

Coverage added by the Stage 4 tests:

- **Amendments and withdrawals (U2):** range-only, severity-only and combined amendments;
  `amended_day`, current ranges/severity, `withdrawn_day` and `409 withdrawn` on further
  amend/withdraw/flag; stale-time ordering; exact idempotent replay bytes despite later
  withdrawal; interval close/reopen across range narrowing/broadening and withdrawal with
  earlier `as_of` history preserved; validation for bad ranges, bounds, keys, severity and
  unknown advisory 404.
- **Late-discovered exploits (U3):** `since` accepted and returned as `exploited_day`;
  body validation for negative/too-large/null/bool/extra keys; `409 before_publication`
  before `409 already_exploited`; flag without `since`; retrospective `as_of` showing
  `exploited` when `since <= as_of`; `known` cutoff hiding a later-accepted exploit flag
  even when its `since` is within `as_of`.
- **Moments, late scans and historical reads (U1/U4):** late scans within 14 days rebuilding
  historical intervals and versions; late-scan response showing the current latest scan;
  same-day scans ordered by acceptance; same-day changes with last accepted winning;
  `as_of` version from the scan state at that day; `last_scan_day` highest scan day;
  scan boundary `highest-14` accepted and `highest-15` `409 stale_time`; `unknown_release`
  after stale; deployment `as_of` criticality/windows/packages/`last_scan_day`/null before
  first scan.
- **`known` snapshots (U5):** `known` with `as_of` excluding a late scan accepted after the
  first day>known request while full `as_of` includes it; `known = highest` matching the
  no-known view; validation order after `as_of`, duplicate/non-canonical/out-of-order/
  missing-`as_of`/above-highest rejection; deployment 404 after valid query validation;
  historical `opened_day`, version, `via`, exploit visibility and summary from the filtered
  snapshot.
- **Accepted risk (U6):** team-own and ops acceptances, cross-team and unknown deployment
  404, unknown/not-exposed/withdrawn advisory `409 not_exposed`, body/key/replay/stale
  checks, overlapping acceptances taking the highest `until`, `accepted_until` on normal
  and historical reads, accepted days not overdue and weight 0, weight/overdue restored
  after `until`, and accepted exposures still counted in `open_exposures`.
- **Plans, accepted risk, severity and failed upgrades (U7):** accepted exposure excluded
  from plan candidates and rule 4; non-accepted exposure still forces an upgrade; expired
  acceptance becoming eligible; severity amendment changing ranking, `fix_by` and
  historical weights; withdrawal removing candidates; late scan removing an exposure from
  later plans; plan not mutating deployments; failed/unchanged scans leaving state and
  intervals intact and later plans offering the same upgrade again; inherited Stage 3
  requirement/shared-slot/fallback and quarter tests still pass.
- **Stage 3 import compatibility (U8):** genuine unmodified `stage-3/server.py` export with
  multi-package requirements/via, nested intervals (open/close/reopen), change, exploit,
  plan, freeze, yank and completed responses imported into Stage 4: `204`, advisories show
  null amended/withdrawn days, exact Stage 3 advisory/release response bytes replayed,
  historical `as_of` 0–5 read with `via` and dynamic severity weights, same-day plan 409,
  freeze/yank preserved, scan and `known` floors `H=8`, preserved non-zero `as_of_floor`,
  tampered and signed-malformed Stage 3 documents rejected with byte-identical export, and
  native Stage 4 round trip of the imported state. Inherited Stage 2/1 import tests pass.
- **Native Stage 4 round trip (U8):** full state with amendment, exploit `since`,
  acceptance, late scan, same-day changes, plan, freeze and completed responses exported as
  `exposure-stage4` v4; after reset and import all current/`as_of` 0–8/`known`/deployment/
  advisory responses match exactly, replay bytes are exact, tampered and signed-malformed
  documents leave state byte-identical, and reset clears acceptances, events, intervals,
  request log, sequence counter and all floors.
- **Inherited contracts (U9):** all adapted Stage 1–3 tests pass (auth/ownership, strict
  bodies, validation order, idempotency retry-before-stale, stale time, dashboard
  data/test IDs/first-50/filter, 50 simultaneous health requests, shared slots, yanks,
  freezes, windows, plan concurrency and export immutability).

## Dashboard browser proof

```sh
python3 stage-4/dashboard_browser_proof.py
```

Observed result (`--session stage4-dashboard-proof`, 60 deployments, 60 plain + 3 Wren
exposures):

```json
{"hiddenBeforeOpen":true,"invalidRows":0,"errorVisible":true,"invalidSummaryHidden":true,"count":50,"first":"exposure-d000/A-plain","last":"exposure-d046/A-plain","plainLast":"exposure-d049/A-plain","filtered":3,"filteredFirst":"exposure-d000/A-wren"}
```

## Container build, RUN.md startup, limits, 50 in-flight and offline health

```sh
docker build -t exposure-stage4:coverage stage-4
docker run -d --name exposure-stage4-runcheck -p 18099:8080 -e PORT=8080 \
  -v exposure-stage4-runcheck-data:/data exposure-stage4:coverage
# GET http://127.0.0.1:18099/health -> 200; POST /_test/reset -> 204; release -> 201
```

Observed: health `200`, reset `204`, release `201` with
`{"release":{"ecosystem":"plain","package":"libz","version":"1.0.0","day":0,"requires":[]}}`
(host port changed from the RUN.md example because 18080 was in use on this host).

```sh
EXPOSURE_IMAGE=exposure-stage4:coverage python3 stage-4/container_limits_probe.py
```

Observed on this host:

```json
{"cpu_nano_cpus": 2000000000, "first_health_status": 200, "image": "exposure-stage4:coverage", "load_probe": {"all_status_200": true, "max_request_seconds": 0.1699, "max_request_under_1s": true, "requests": 50, "wall_seconds": 0.1796}, "memory_limit_bytes": 3221225472, "network": "none", "post_probe_memory_usage": "28.25MiB / 3GiB", "start_to_health_seconds": 0.665}
```

This verifies `--network none`, configured 2 CPU / 3 GiB, first in-container `/health` in
0.665 s, and 50/50 synchronized responses under 1 s.

## Abrupt zero-grace container restart

```sh
EXPOSURE_IMAGE=exposure-stage4:coverage python3 stage-4/restart_persistence_proof.py
```

The probe prepares releases with `requires`, an advisory amendment, exploit `since`, a
non-zero acceptance, a change, two late scans creating interval history, replay keys for
release/amendment/acceptance, 16 current/`as_of`/`known`/deployment/advisory captures and
the full export; it then `docker kill`s the container with no grace period, starts it
again on the same volume, and compares everything. Observed:

```json
{"captures_equal": true, "export_equal": true, "image": "exposure-stage4:coverage", "replays_exact": true, "restart_health": 200}
```

Checked captures included `/exposures?as_of=0..5`, `/exposures?as_of=4&known=4`,
`/summary?as_of=4&known=4`, `/summary?as_of=3&known=4`, `/deployments/d1?as_of=0,4` and
`/advisories/A1`; replayed keys were `restart-release-key`, `restart-amend-key` and
`restart-accept-key`.

## Performance probes

```sh
python3 stage-4/plan_performance_probe.py 50
python3 stage-4/plan_performance_probe.py 200
python3 stage-4/history_performance_probe.py
```

Observed plan timings on the 300-deployment / 100-package / 3,000-release / 600-advisory
/ 43,128-open-exposure fixture: **0.5560 s** for 50 slots (2,489 upgrades) and **0.4284 s**
for 200 slots (4,410 upgrades), both under 1 s.

Observed history timings on a 300-deployment / 1,500-scan-event / 600-advisory fixture:
`GET /summary?as_of=40&known=40` **0.0210 s**, `GET /exposures?as_of=40&known=40&limit=100`
**0.0173 s**, and a late scan at `highest-14` with interval rebuild **0.0346 s**.

## Not measured / explicit limits

- Peak memory at the maximum dataset was not measured; the memory figure is a
  point-in-time Docker Desktop sample after the 50-request health probe.
- The performance fixtures are populated directly into SQLite rather than through
  thousands of mutating HTTP requests; they measure request-side plan generation,
  snapshot reconstruction and late-scan rebuild at the Stage 1 volume counts.
- In-place migration of an existing Stage 1/2/3 SQLite database is out of scope as planned;
  state transfer is by `GET /_test/export` and `POST /_test/import`.
