# Change: class-coverage-floor

## Why

A requested class that produces zero candidates terminates silently. Gapfill —
the only recovery edge inside the loop — emits what a model proposes; in scan
`ebdafaba` (vulnerable-fastapi, focus secrets / idor / command_injection / ssrf)
ssrf received no hunt candidates and gapfill never re-queued it.
`class-neutral-gap-rehunt` re-hunts class gaps inside the loop; this change is
the backstop after it: a requested class still at zero that no mechanism handled
gets one forced pass, and a class the pass cannot cover is marked honestly.

The report prints "Full coverage: no items were skipped." whenever
`skipped_items` is empty — a claim keyed on per-task rows, not per-class state
(exercised: requested `[secrets, ssrf]`, completed `[secrets]`, empty rows
renders "Full coverage"). A requested class with no tasks produces no row at
all. Class coverage must be guaranteed by the workflow, not by a model roll or
the incidental shape of per-task rows.

## What Changes

- After the coverage loop stops for any reason but budget, the workflow reads
  the shared per-class computation `class_coverage_state` (defined in
  `openspec/changes/class-neutral-gap-rehunt/design.md`, §The shared
  computation; built by that change) and runs one bounded forced round for
  requested classes at zero candidates: it mints a forced task for each class
  that no earlier decision skips (not excluded, no re-hunt task, class-wide
  cell not `terminal_uncovered`) and drives any minted-but-unhunted re-hunt
  task itself.
- The forced pass is one extra round through the existing per-round path
  (`_run_round`): its candidates take the round's normal dedup and validation.
  Validation runs inside every round today, so the September placement "before
  validation begins" matches nothing and is replaced by this round shape.
- Forced tasks carry the new `AgentTask.source` value `forced-class-hunt`,
  class-wide scope `"."`, and a deterministic id; they are persisted before the
  forced round hunts them. Each requested class is forced at most once per scan;
  a class whose re-hunt already ran is never forced, and a minted-but-unhunted
  re-hunt is driven by the forced round rather than re-minted.
- A `class_coverage_floor` event records the decision per zero-candidate class
  (class, task id, outcome, candidates after, forced rounds).
- Honest accounting: every requested class still at zero candidates gets a
  class-level row in the ledger's `skipped_items` with a reason naming what
  happened (`forced_hunt_exhausted`, `class_rehunt_exhausted`,
  `class_rehunt_unhunted`, `forced_hunt_skipped_budget`, `excluded_by_scope`,
  `terminal_uncovered`). A re-hunt minted but never hunted is driven by the
  forced round on a non-budget stop; on a budget stop it is recorded
  `class_rehunt_unhunted`, never as a pass that ran. Per-task skipped rows label
  never-hunted tasks honestly (not "no finding from hunt agent"). The existing
  report template renders these rows; the coverage section can never read
  "Full coverage" while a requested class went unhunted.
- A knob `forced_class_hunt_max_rounds` (default 1) bounds the forced rounds; a
  failed forced hunt may retry the same task within the knob, never beyond it.

## Impact

- **Specs**: `coverage-ledger-and-gapfill` (ADDED: "Zero-candidate class floor"),
  `hunt-stage` (ADDED: "Class-scoped forced hunt pass"). No existing requirement
  is modified: the floor is not a gapfill emission (it fires after the loop with
  its own source), so "Gapfill re-queues under-covered cells" is untouched, and
  terminal cells are respected, not overridden ("Tier-aware coverage threshold
  with terminal uncovered state").
- **Code**: `src/quarry_workflows/coverage_loop.py` (pure forced-task builder +
  accounting helper + hunted-vs-minted re-hunt distinction),
  `src/quarry_workflows/run_scan.py` (post-loop decision, forced round, events),
  `src/quarry_workflows/coverage_stage.py` (class-level skipped rows + honest
  never-hunted per-task rows in `record_coverage`), `src/quarry/schemas.py` (the
  new `source` literal value), `src/quarry/panel_config.py` +
  `src/quarry_server/routers/scans.py` (the knob). Persistence needs no migration
  (`AgentTaskRecord.source` is a string column); the hunt panel resolves by role,
  not source.
- **Cost**: at most one forced task per requested class per scan, and only for
  classes with no re-hunt (a minted-but-unhunted re-hunt is driven, not re-minted,
  so it adds no task) — together with `class-neutral-gap-rehunt`, at most one
  extra hunt task per requested class per scan in total (≤ 21 for the full enum),
  within at most `forced_class_hunt_max_rounds` extra rounds (default 1).
- **Non-goals**: per-class candidate quality (validation's job); classes outside
  the scan focus; per-class sink sweeps; changing the gapfill round cap or yield
  bar; the streaming re-architecture of the round loop (the separate
  `codebase-cruft-purge` change queued behind this lane); any dependency change.
  The in-loop class re-hunt belongs to `class-neutral-gap-rehunt`, not here.
