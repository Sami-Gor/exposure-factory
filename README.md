# Exposure Dark Factory (Starfield x BAND)

Autonomous multi-agent software factory built in Band Desktop for the Starfield x BAND Dark Factory Hackathon (**Exposure** track, Stages 1–4).

## Results
- **Track:** Exposure
- **Completed Stages:** Stages 1, 2, 3, and 4 (`stage-1/`, `stage-2/`, `stage-3/`, `stage-4/`)
- **Verification:** Passed `python -m harness run --track exposure --repo . --stage 4 --mode isolated` (highest contiguous stage: 4; all 4 stages pass in isolated mode).

## Repository Layout
- `stage-1/` — Dockerized Stage 1 Exposure HTTP service (`Dockerfile`, `RUN.md`, `PLAN.md`, `server.py`, `test_stage1.py`)
- `stage-2/` — Dockerized Stage 2 Exposure HTTP service (upgrade from Stage 1, dashboard, persistence, tests, probes)
- `stage-3/` — Dockerized Stage 3 Exposure HTTP service (upgrade from Stage 2, history/planning, tests, probes)
- `stage-4/` — Dockerized Stage 4 Exposure HTTP service (upgrade from Stage 3, amendments/withdrawals, v4 export, tests, probes)
- `mandates/` — Role mandates for each factory seat
- `FACTORY.md` — Factory architecture, agent roster, and workflow
- `room.json` — Unmodified Band Desktop room session export
- `usage.json` — Token usage telemetry
