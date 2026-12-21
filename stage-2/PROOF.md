# Stage 2 coverage evidence

Run from the repository root.

## Functional and comparator coverage

```sh
python3 -m py_compile stage-2/server.py stage-2/test_stage2.py stage-2/dashboard_browser_proof.py stage-2/load_probe.py stage-2/container_limits_probe.py
python3 -m unittest discover -s stage-2 -p 'test_*.py' -v
```

The suite passes 17 tests. It includes table-driven valid/invalid version boundaries,
ordering and equivalence for all four ecosystems; all Stage 1 mutation and read routes;
Stage 1 import/export and exact retry replay; day, window, freeze, yank, vulnerability
range, shared-slot and plain per-deployment slot planning; and the invariant that an
under-filled plan has no other eligible exposure-closing upgrade.

The quarter-loss fixture uses a severity-80 exposure on a criticality-3 deployment, opened
at day 0 with `fix_by=30`. The Stage 2 starting policy and service both select the oldest
fixing release (`2.0.0`) in the day-0 plan. Their policy loss is 0 for the 90-day quarter.
The no-upgrade comparison is `31 * 240 + 59 * 1200 = 78,240`, because days 31-89 are
overdue. The assertion checks that the Stage 2 result matches the reference policy and is
lower than the no-upgrade baseline.

## Dashboard browser proof

```sh
python3 stage-2/dashboard_browser_proof.py
```

The harness starts a temporary local service, creates 60 plain and 3 Wren exposures, then
uses an isolated Playwright CLI browser. The browser check confirmed: no summary is visible
before opening; an invalid token shows an error and no exposure rows or summary; opening
with the ops token renders the first 50 rows; the all-ecosystems page ends at
`exposure-d046/A-plain` because the first three deployments each have two rows; selecting
plain ends at `exposure-d049/A-plain`; selecting Wren shows exactly three rows starting at
`exposure-d000/A-wren`.

Observed result:

```json
{"hiddenBeforeOpen":true,"invalidRows":0,"errorVisible":true,"invalidSummaryHidden":true,"count":50,"first":"exposure-d000/A-plain","last":"exposure-d046/A-plain","plainLast":"exposure-d049/A-plain","filtered":3,"filteredFirst":"exposure-d000/A-wren"}
```

## Startup, resource configuration, and 50 in-flight requests

```sh
docker build -t exposure-stage2:coverage stage-2
EXPOSURE_IMAGE=exposure-stage2:coverage python3 stage-2/container_limits_probe.py
```

The probe starts the container with `--network none --cpus=2 --memory=3g`, waits for an
in-container `/health` response, verifies Docker's configured CPU, memory and network
limits, and executes `load_probe.py` inside the container. Each health request has a
one-second timeout; 50 clients synchronize before sending their requests.

Observed result on this host: network `none`, 2,000,000,000 NanoCPUs, 3,221,225,472-byte
memory limit, first health response in 0.722 seconds, 50/50 responses 200, maximum request
time 0.1658 seconds, total probe 0.1768 seconds, and a post-probe Docker memory sample of
21.39 MiB / 3 GiB. An initial run before the listener backlog was raised to 128 timed out
under the synchronized 50-client burst; the final run above passed with the larger accept
queue. This verifies the configured limits and the specified 50-request and startup checks.
It does not measure peak memory at the maximum 300-deployment/3,000-release dataset; the
memory figure is a point-in-time Docker Desktop sample after the health probe, not a
continuous high-water measurement.
