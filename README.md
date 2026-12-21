# Exposure Dark Factory (Starfield x BAND)

Autonomous multi-agent software factory built in Band Desktop for the Starfield x BAND Dark Factory Hackathon (**Exposure** track, Stage 1).

## Results
- **Track:** Exposure
- **Completed Stage:** Stage 1 (`stage-1/`)
- **Verification:** Passed `python -m harness run --track exposure --repo . --stage 1 --mode isolated` on the first attempt.

## Repository Layout
- `stage-1/` — Dockerized Stage 1 Exposure HTTP service (`Dockerfile`, `RUN.md`, `PLAN.md`, `server.py`, `test_stage1.py`)
- `mandates/` — Role mandates for each factory seat
- `FACTORY.md` — Factory architecture, agent roster, and workflow
- `room.json` — Unmodified Band Desktop room session export
- `usage.json` — Token usage telemetry
