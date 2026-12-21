# Stage 3 coverage and proof evidence

Run from the repository root on branch `exposure-stage3`, based on
`5b51a25aa0df3411c80b64a0a94ed61d9caa966c` (`stage-2/` baseline). All changes are under
`stage-3/`.

## Compile, tests and whitespace

```sh
python3 -m py_compile stage-3/server.py stage-3/test_stage3.py \
  stage-3/dashboard_browser_proof.py stage-3/load_probe.py \
  stage-3/container_limits_probe.py stage-3/restart_inside_probe.py \
  stage-3/restart_persistence_proof.py stage-3/plan_performance_probe.py
python3 -m unittest discover -s stage-3 -p 'test_*.py' -v
git diff --check
```

Observed: `py_compile` passed, `git diff --check` clean, and the suite passed all **26 tests**
(17 adapted Stage 1/2 regression tests plus 9 Stage 3 tests) in about 16.5 seconds.

Coverage added by the Stage 3 tests:

- **Release `requires` (U2):** valid `requires` with/without `ecosystem`, explicit `[]`,
  always-present `requires` on release records, request spellings preserved; 422 rejections
  for non-list, `>10` requirements, extra/missing item or range keys, `ecosystem` inside a
  requirement, self target, duplicate target, invalid target name, invalid ecosystem bound,
  `introduced >= fixed`, and invalid body preceding a reused idempotency key.
- **Requirement relation, top-level packages and `via` (U3):** semantic release lookup
  across ecosystems (including Wren build metadata), spec-style `api`/`worker` `via`,
  sorted/no-repeat top-level lists, non-holding range still creating a structural edge,
  cycle with no top-level entry yielding `[]` and an external root yielding `["root"]`,
  same package name in different ecosystems not linked, historical `via` differing from
  current after a later scan, and imported Stage 2 state yielding `[package]`.
- **Historical `as_of` reads (U1/U4):** exposure interval open → version update → close →
  reopen, same-day close/reopen, historical `version` from the latest scan at or before
  `as_of` rather than a later mutable row value, historical `via`, `exploited`/`overdue`
  and summary weights at days 0–8 including overdue and exploited states, historical
  deployment criticality/windows/packages/`last_scan_day` and `null` before first scan,
  filters/`limit`/`after`/`has_more`, `as_of = highest_day` equality with current reads,
  canonical integer validation, duplicate rejection, validation precedence against 404 and
  auth, and Stage 1/Stage 2 import `as_of` floors.
- **Stage 3 plan rule 3/rule 4 and starting policy (U5):** the spec's `libz`/`api`/`worker`
  example producing the 3-upgrade plan at 3 slots and `[]` at 2 slots, rule 3(a) helper
  upgrade for a required dependency, re-walk after a later upgrade unlocks an earlier
  higher-ranked exposure, oldest-target ordering, shared vs per-deployment slot behavior,
  and rule-3/rule-4 validity plus policy equivalence checked against an independent
  brute-force reference on 200 randomized small plain/Wren fixtures during development.
- **Import/export compatibility (U6):** genuine unmodified `stage-2/server.py` export with
  multiple ecosystems, yank/freeze/exploit/plan and completed responses imported into
  Stage 3; ecosystems preserved, `requires == []`, exposures mapped to open intervals, same
  day plan 409, freeze applies, exact pre-export response bytes replayed, floor rejects
  `/summary?as_of=9` and accepts `as_of=10`, native Stage 3 export/import preserves the
  floor, reset clears it; genuine `stage-1/server.py` export regression still passes with
  exact replay and floor; native Stage 3 round trip preserves `requires`, open/closed
  interval history, `as_of` 0–4 responses, replay bytes, and rejects tampered or
  re-signed-malformed documents without changing the export bytes.
- **Inherited contracts (U7):** all adapted Stage 2 tests still pass unchanged in behavior,
  including auth/ownership, strict bodies, idempotency retry-before-stale, stale time,
  dashboard data/test IDs/first-50/filter, 50 simultaneous health requests, shared slots,
  freeze/yank/window eligibility, plan concurrency and export immutability.

## Dashboard browser proof

```sh
python3 stage-3/dashboard_browser_proof.py
```

Observed result (`--session stage3-dashboard-proof`, 60 deployments, 60 plain + 3 Wren
exposures):

```json
{"hiddenBeforeOpen":true,"invalidRows":0,"errorVisible":true,"invalidSummaryHidden":true,"count":50,"first":"exposure-d000/A-plain","last":"exposure-d046/A-plain","plainLast":"exposure-d049/A-plain","filtered":3,"filteredFirst":"exposure-d000/A-wren"}
```

The dashboard source and `data-testid` behavior are carried unchanged from Stage 2; the
extra exposure `via` field does not affect rendering.

## Container build, RUN.md startup, limits, 50 in-flight and offline health

```sh
docker build -t exposure-stage3:coverage stage-3
docker run -d --name exposure-stage3-runcheck -p 18099:8080 -e PORT=8080 \
  -v exposure-stage3-runcheck-data:/data exposure-stage3:coverage
# GET http://127.0.0.1:18099/health -> 200; POST /_test/reset -> 204; release -> 201
```

Observed: health `200`, reset `204`, release `201` with
`{"release":{"ecosystem":"plain","package":"libz","version":"1.0.0","day":0,"requires":[]}}`
(the host port was changed from the RUN.md example because 18080 was already in use on
this host; the image, `PORT`, volume and command shape are the documented startup).

```sh
EXPOSURE_IMAGE=exposure-stage3:coverage python3 stage-3/container_limits_probe.py
```

Observed on this host:

```json
{"cpu_nano_cpus": 2000000000, "first_health_status": 200, "image": "exposure-stage3:coverage", "load_probe": {"all_status_200": true, "max_request_seconds": 0.217, "max_request_under_1s": true, "requests": 50, "wall_seconds": 0.227}, "memory_limit_bytes": 3221225472, "network": "none", "post_probe_memory_usage": "24.42MiB / 3GiB", "start_to_health_seconds": 0.626}
```

This verifies `--network none`, configured 2 CPU / 3 GiB, first in-container `/health` in
0.626 s, and 50/50 synchronized responses under 1 s.

## Abrupt zero-grace container restart

```sh
EXPOSURE_IMAGE=exposure-stage3:coverage python3 stage-3/restart_persistence_proof.py
```

The proof starts the container with `--network none` and a named volume, prepares a Wren
fixture with `requires` on two releases, an exposure interval history (open day 0, close
day 2, reopen day 3, exploit day 4) and a completed idempotent release response, captures
`/exposures`, `/summary` and `/deployments/d1` at `as_of=0..4`, then `docker kill`s the
container with no grace period, starts it again on the same volume, and replays the release
and all historical reads. Observed:

```json
{"historical_as_of_days_checked": ["0", "1", "2", "3", "4"], "historical_equal": true, "image": "exposure-stage3:coverage", "replay_exact": true, "restart_health": 200}
```

## Plan time budget on a representative large fixture

```sh
python3 stage-3/plan_performance_probe.py 50
```

The probe starts the service with a temporary database, populates the Stage 1 volume
limits through direct SQLite rows (300 deployments, 100 packages in four ecosystems, 3,000
releases with requirements, 600 advisories, 30 packages per deployment, ~43k open
exposures), then measures a `POST /plans` request end-to-end over HTTP. Observed:

```json
{"fixture": {"advisories": 600, "deployments": 300, "exposures": 43128, "packages": 100, "releases": 3000}, "limit_seconds": 1.0, "plan_seconds": 0.5479, "slots": 50, "status": 201, "under_limit": true, "upgrades": 2489}
```

Additional runs with `slots=200` and `slots=1000` completed in 0.4239 s (4,410 upgrades)
and 0.4722 s (6,309 upgrades) on the same fixture.

## Not measured / explicit limits

- Peak memory at the maximum dataset was not measured; the memory figure is a
  point-in-time Docker Desktop sample after the 50-request health probe, not a continuous
  high-water mark.
- The plan performance fixture is populated directly into SQLite rather than through
  3,000+ mutating HTTP requests; it measures request-side plan generation and response
  serialization against the Stage 1 volume counts.
- In-place migration of an existing Stage 1/2 SQLite database is out of scope as planned;
  state transfer is by `GET /_test/export` and `POST /_test/import`.
