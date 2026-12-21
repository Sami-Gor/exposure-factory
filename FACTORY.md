# Factory Architecture

## Seats (5 Agents in One Band Room)
1. **Delivery Manager** — Orchestrates phases across Stages 1–4, enforces git hygiene and stage isolation, manages review limits, and performs fallback verification when a reviewer seat is unreachable.
2. **Plan Author** — Translates each stage specification (`stage-1.md` through `stage-4.md`) and inherited contracts into `stage-N/PLAN.md`.
3. **Plan Reviewer** — Independently audits `stage-N/PLAN.md` for spec coverage and contract clarity.
4. **Code Author** — Implements each stage's Dockerized Python HTTP service, test suite, probes, `Dockerfile`, `RUN.md`, and `PROOF.md` in an isolated git worktree.
5. **Code Reviewer** — Independently audits commits for correctness, regressions, offline `--network none` execution, and zero-grace restart persistence.

## Workflow (Repeated Across Stages 1–4)
1. **Planning Gate:** Plan Author writes `stage-N/PLAN.md`; Plan Reviewer (or Delivery Manager fallback) audits and approves the plan commit.
2. **Implementation Gate:** Code Author builds `stage-N/` in an isolated git worktree (`exposure-stageN`) without modifying prior stages, running unit, Docker, offline, restart, and performance checks.
3. **Code Review Gate:** Code Reviewer (or Delivery Manager fallback) audits the fixed commit, verifies all checks, and hands off a clean commit.
4. **Verification Gate:** The human operator merges the clean commit to `main` and runs `python -m harness run --track exposure --repo . --stage 4 --mode isolated` to confirm all contiguous stages (1–4) pass.
