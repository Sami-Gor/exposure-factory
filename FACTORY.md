# Factory Architecture

## Seats (5 Agents in One Band Room)
1. **Delivery Manager** — Orchestrates phases, enforces git hygiene, manages review limits, and escalates blocking decisions to the human operator.
2. **Plan Author** — Translates `stage-1.md` into `stage-1/PLAN.md`.
3. **Plan Reviewer** — Independently audits `stage-1/PLAN.md` for spec coverage and contract clarity.
4. **Code Author** — Implements the Dockerized Python HTTP service, tests, `Dockerfile`, and `RUN.md`.
5. **Code Reviewer** — Independently verifies code quality, regressions (R1–R6), offline `--network none` execution, and restart persistence.

## Workflow
1. **Planning Gate:** Plan Author writes `stage-1/PLAN.md`; Plan Reviewer audits and iterates until coverage is complete.
2. **Implementation Gate:** Code Author builds `stage-1/` in an isolated git worktree (`exposure-stage1`) and runs unit + Docker checks.
3. **Code Review Gate:** Code Reviewer audits the commit, reports findings (R1–R6), verifies fixes at clean HEAD (`a23be39`), and signs off.
4. **Verification Gate:** The human operator runs `python -m harness run --track exposure --stage 1 --mode isolated` to confirm Stage 1 passes.
