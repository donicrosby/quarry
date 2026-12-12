# Design: class-coverage-floor

## Context

The loop ends without a per-class check: `loop_stop_reason`
(`src/quarry_workflows/coverage_loop.py`) returns `budget`, `convergence`,
`finding_plateau` or `round_cap`, and the workflow goes straight to COVERAGE /
REPORT (`src/quarry_workflows/run_scan.py`). Exercised against the tree:

- a requested class at zero candidates with a silent gapfill model yields no
  re-hunt and no record;
- the report prints "Full coverage: no items were skipped." whenever
  `skipped_items` is empty, even with a requested class absent from
  `vuln_classes_completed`; `skipped_task_records` emits rows per task, so a
  requested class with no tasks produces no row;
- `vuln_classes_completed` is filled from `final_findings` by `record_coverage`
  ("completed" = has a promoted final, not "has a candidate") — the lane brief's
  claim that nothing fills it is stale;
- validation runs inside every round (`_run_round`), so a forced pass cannot sit
  "before validation begins"; it must be a round whose candidates take that
  round's dedup and validation;
- round-scoped resume exists: `ROUND:<n>:TRACER` markers decode via
  `_round_cursor_from_stage`, persisted tasks reload through `_load_agent_tasks`,
  and tasks with `round_index >= start_round` re-enter the queue.

## Goals / Non-Goals

**Goals:**
- Every requested class with zero candidates at loop end gets one forced hunt
  pass — unless the scan is over budget, the class was already handled, or the
  class is excluded / its class-wide cell terminal.
- A class the forced pass cannot cover (or that budget skipped) appears in the
  report in its own words; "Full coverage" can never print while a requested
  class went unhunted.
- Bounded by construction: at most one forced task per class per scan, at most
  `forced_class_hunt_max_rounds` forced rounds (default 1).

**Non-Goals:**
- No in-loop class re-hunt (that is `class-neutral-gap-rehunt`); no candidate
  quality judgment; no change to the round cap, yield bar, or gapfill; no
  dependency change; no report-template redesign (the existing skipped-coverage
  table carries the new rows).

## The shared computation (cited, not redefined)

The per-class coverage state is defined ONCE in
`openspec/changes/class-neutral-gap-rehunt/design.md`, §"The shared computation":
`class_coverage_state` in `src/quarry_workflows/coverage_loop.py`, returning
`candidate_count` (candidates of the class in the accumulated set, before
validation verdicts and before tier discounting, every emitter counted) and
`surviving_count` (finals + needs-proof retentions). This change builds no second
implementation; its build boxes cite that change's task 3.2.

The floor reads exactly one projection: **`candidate_count == 0`**. A class
whose only candidates are discounted model judgments is not at zero — that is
the tier mechanism's business. A class whose candidates were all refuted is not
at zero either — the re-hunt mechanism owns that case inside the loop.

## Where this change fires

After the loop stops for any reason **but budget** — including the case where
the loop body never ran (no tasks; `loop_stop_reason_final` stays None), which
is exactly the never-hunted-class case. On a budget stop the floor does not
force: no extra model spend after the cap is exhausted. The decision and
accounting still run in record-only mode on a budget stop — every zero class
gets its `class_coverage_floor` event (outcome `forced_hunt_skipped_budget`)
and its class-level row instead of a forced pass.

Decision per requested class at zero candidates (pure helper
`forced_class_hunt_gaps`, beside the shared computation in `coverage_loop.py`):

1. excluded by a `vuln_class` scope exclusion → skip (the fan-out guard would
   drop the task); reason `excluded_by_scope`;
2. a re-hunt task for the class exists (the re-hunt's deterministic id in
   `all_agent_tasks`) → skip — the class already got its one mechanism-granted
   extra pass; reason `class_rehunt_exhausted`;
3. the class-wide cell `(".", C)` is `terminal_uncovered` in the final ledger →
   skip (see "Terminal cells"); reason `terminal_uncovered`;
4. otherwise → force: mint one task, persist it, hunt it in the forced round.

The decision reads persisted state (`all_agent_tasks` reloads from the DB on
resume), so it is resume-stable.

## The forced round

- `build_forced_class_hunt_tasks` (pure, in `coverage_loop.py`, the
  `build_feedback_tasks` precedent) mints one `AgentTask` per forced class:
  `vuln_class=C`, `scope="."`, `source="forced-class-hunt"`,
  `id = sha256(f"forced-class-hunt|{scan_id}|{class}".encode()).hexdigest()[:32]`,
  `task_name = forced-class-hunt-<class>`, a deterministic f-string
  `task_prompt` naming the class and the forced pass, `created_at` passed in
  from `workflow.now()`. No template rendering in workflow code — `hunt_impl`
  renders the class template from `vuln_class` (per-class template, generic
  `hunt/hunt` fallback for classes without one, e.g. `supply_chain`).
- Tasks are stamped `round_index = <forced round index>` (last loop round + 1,
  or 0 when the loop never ran) and persisted via `save_agent_task` BEFORE the
  forced round hunts them — the ADR-D3 persist-before-hunt rule.
- The forced round runs through the existing `_run_round`: hunt →
  AGENTIC_VALIDATE → DEDUP → (PROVE) → TRACER. Its candidates take the normal
  path with no priority boost. No gapfill edge and no feedback edge run after
  the forced round; the loop does not restart.
- Knob `forced_class_hunt_max_rounds` (RunScanInput; `ScanDefaultsConfig` in
  `src/quarry/panel_config.py`, default 1, resolved by the API layer in
  `src/quarry_server/routers/scans.py` like `max_coverage_rounds`). With the
  default, exactly one forced round. A forced hunt that FAILED (task error /
  `hunt.task_failed`) may be retried in a further forced round while rounds
  remain — re-hunting the SAME task id, never minting a new task for the class.
  A forced hunt that COMPLETED (with or without candidates) is never re-hunted.
  A class whose forced pass completed at zero is marked `forced_hunt_exhausted`.

**Rejected alternatives:** the September placement "after the final hunt round,
before validation" (validation is per round — there is no such seam); a second
gapfill-style loop after the stop (reopens convergence/spin and re-queues cells
the tier mechanism made terminal); per-scope forced tasks (cost N×R, and scoped
cells may be terminal); overriding terminal cells (breaks the tier economics).

## Cells, sources, ids

- `source="forced-class-hunt"` — a NEW value in the `AgentTask.source` literal
  (`src/quarry/schemas.py`). The `authz-matrix` precedent: a distinct source is
  a distinct `cell_key` namespace, so a forced task is never dropped by
  `dedup_new_tasks` against recon/gapfill/feedback cells, and the once-per-scan
  guard (deterministic id in persisted tasks) is the only bound needed.
- Consumers of the literal, verified: persistence — `AgentTaskRecord.source` is
  a plain string column (`src/quarry_persistence/repositories.py`), no
  migration; the hunt panel — `panel_json_for_role(scan, "hunt")` resolves by
  ROLE, not source, so model-config resolution is unchanged (the brief's concern
  does not apply); `compute_cell_coverage` — only `source="gapfill"` marks a
  cell gapfill-hunted, so forced tasks never create or extend terminal state
  (the loop is over; the final ledger reports their cells' occupancy honestly);
  replay resolvers — id overlay applies to `source="recon"` tasks only, forced
  tasks are persisted rows, not re-derived; candidate attribution — the workflow
  stamps `metadata.hunt_task_id` on every hunt candidate, so forced candidates
  attribute to the forced task (and its source) exactly like any hunt candidate,
  keeping "Candidates carry their source" satisfied.
- `scope="."` — one class-wide task whether the class was hunted in some scopes
  or never hunted at all; the repo-root convention `emit_agent_tasks` uses.

## Terminal cells

The floor does NOT override `terminal_uncovered`. It mints no task whose
`(scope, vuln_class)` cell is terminal: a terminal class-wide cell `(".", C)`
blocks the forced pass (reason `terminal_uncovered`). Scoped terminal cells
`(S, C)` do not block the class-wide pass: the forced task targets the
class-wide cell, not the terminal one, and the floor is not a gapfill re-hunt —
the tier-aware requirement excludes terminal cells from *gapfill* re-hunts, and
no gapfill task is minted here. This keeps the tier mechanism's economics (no
spinning on discounted-only cells) while the bounded once-per-scan backstop
still covers classes the loop never reached.

## Honest accounting (the surface)

- **Event**: `class_coverage_floor`, appended workflow-side per requested class
  at zero candidates when the floor decision runs. Payload: `vuln_class`,
  `task_id` (empty when none minted), `outcome` ∈ {`covered`,
  `forced_hunt_exhausted`, `forced_hunt_skipped_budget`, `class_rehunt_exhausted`,
  `excluded_by_scope`, `terminal_uncovered`}, `candidates_after`,
  `forced_rounds`. Happy path (no zero classes): no events.
- **Persisted field**: the ledger's `skipped_items` — one class-level
  `CoverageGap` row per requested class still at zero candidates after the
  decision, with `vuln_class` set and `reason` the outcome token (same vocabulary
  as the event; `covered` classes get no row). Rows are computed by a pure
  helper `class_coverage_skipped_records` and appended to the per-task rows in
  `record_coverage` (`src/quarry_workflows/coverage_stage.py`), which receives
  the loop stop reason and the needs-proof retentions it needs. The forced task
  row itself (source, deterministic id) is the other persisted record.
- **Report line**: the existing `### Skipped coverage` table renders each row
  (Class column = the class value, Reason column = the token, Recommended next
  task = a manual focused hunt for the class). No template change.
- **The "Full coverage" guarantee, by construction**: a requested class that
  went unhunted ends at zero candidates (sweeps count as examination — their
  candidates enter the same accumulator); every zero requested class gets a
  class-level row; therefore `skipped_items` is non-empty whenever a requested
  class went unhunted, and the template's `Full coverage: no items were
  skipped.` branch cannot fire. The guarantee is structural (per-class
  accounting), not incidental (per-task rows).

Reason decision order for a zero class: `excluded_by_scope` →
`class_rehunt_exhausted` → `forced_hunt_skipped_budget` → `terminal_uncovered` →
(after the forced round) `forced_hunt_exhausted` or `covered`. Every zero class
lands in exactly one.

## Relation to the existing requirements

- "Gapfill re-queues under-covered cells": the floor is not gapfill — it fires
  after the loop with its own source and its own round. The requirement governs
  the gapfill edge and holds unchanged.
- "Tier-aware coverage threshold with terminal uncovered state": respected (see
  "Terminal cells"); forced tasks never mark cells gapfill-hunted, so the
  terminal state's semantics are untouched.
- "Coverage ledger records covered and skipped units": the class-level rows
  extend exactly this vocabulary — skipped units are recorded, never omitted.
- "Focus and exclusion drops before fan-out": excluded classes are skipped at
  decision time; the floor never mints a task the guard would drop.

## Resume and replay

Forced ids are deterministic; `created_at` comes from `workflow.now()`; tasks
are persisted before the forced round hunts them. On resume, persisted forced
tasks reload (`_load_agent_tasks`); the once-per-scan id guard prevents a second
forcing; pending forced tasks (`round_index >= start_round`) re-enter the hunt
queue through the existing round-scoped resume path. A history containing the
forced round replays deterministically (the
`test_multi_round_history_replays_deterministically` Replayer pattern).

## Structural constraint

The streaming re-architecture (`codebase-cruft-purge`) sits right behind this
lane. All new logic lives in pure helpers beside those in `coverage_loop.py`
(`forced_class_hunt_gaps`, `build_forced_class_hunt_tasks`,
`class_coverage_skipped_records`), each with unit tests; the workflow wiring is
the minimum they need (decide, persist, run one round, append events, extend
the skipped rows). The streaming change moves the wiring, not the helpers.