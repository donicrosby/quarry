# Design: class-neutral-gap-rehunt

## Context

Verified against the tree at the lane's base (read from code; the load-bearing
parts exercised with throwaway drivers, results below):

- `gapfill_impl` (`src/quarry_activities/gapfill.py`) builds tasks from exactly
  two sources — hunter self-reported gaps and the gapfill agent's
  `GapfillResponse.gaps` — then appends exploratory investigations and drops
  tasks targeting `terminal_uncovered` cells. Exercised: with a requested class
  at zero candidates and a model client proposing nothing, it returns `[]`.
- `loop_stop_reason` (`src/quarry_workflows/coverage_loop.py`) takes no
  class-state input; it returns `budget`, `convergence`, `finding_plateau` or
  `round_cap`. After a stop the workflow goes straight to COVERAGE / REPORT.
- `compute_cell_coverage` (`src/quarry_activities/coverage.py`) creates cells
  only for tasks carrying a `vuln_class`; a requested class that never received
  a task has no cell. Exercised: a never-hunted requested class produces no cell.
- `cell_key` is `(scope, vuln_class, source)`; `dedup_new_tasks` drops a task
  whose key was already hunted. Exercised: a same-source re-queue of a hunted
  cell is dropped; a distinct source survives; a class-wide `(".", C, "gapfill")`
  task survives a hunted scoped `(S, C, "gapfill")` cell.
- Validation runs inside every round (`_run_round` in
  `src/quarry_workflows/run_scan.py`: HUNT → AGENTIC_VALIDATE → DEDUP → PROVE →
  TRACER). Rejected candidates stay in the accumulated candidate list; the
  `finding.rejected` event records the rejection. Needs-proof candidates are
  retained in `needs_proof_findings` with `FindingStatus.NEEDS_PROOF`.
- The report's coverage section (`src/quarry_activities/reporting.py`) prints
  "Full coverage: no items were skipped." whenever `skipped_items` is empty.
  Exercised: with requested `[secrets, ssrf]`, completed `[secrets]` and empty
  `skipped_items`, it prints "Full coverage" — the claim is keyed on skipped
  rows, not on per-class state. `skipped_task_records`
  (`src/quarry_workflows/coverage_stage.py`) emits rows per task, so a requested
  class with no tasks produces no row at all.
- `vuln_classes_completed` IS filled today: `record_coverage`
  (`src/quarry_workflows/coverage_stage.py`) passes the classes of
  `final_findings`. The lane brief's claim that nothing fills it is stale — its
  grep pattern missed the `completed_vuln_classes=` keyword at the call site.
  "Completed" means "has a promoted final finding", not "has a candidate".
- Deterministic sweeps (secrets, ssrf, tempfile-race, terminal-escape) feed
  candidates into the same accumulator and the same validation path as hunt
  candidates. They cover specific classes, not all 21 enum members.
- `hunt_impl` renders `prompts/hunt/<class>.1.0.0.j2` for any task with
  `vuln_class` set, falling back to the generic `hunt/hunt` template
  (`supply_chain` has no per-class template; exercised). Task construction
  therefore needs no template rendering — setting `vuln_class` is sufficient.
- The hunt panel resolves by role (`panel_json_for_role(scan, "hunt")`), not by
  task source; a new task source changes nothing about model-config resolution.

## Goals / Non-Goals

**Goals:**
- A requested class with zero candidates, or with no surviving candidate, gets
  one class-scoped re-hunt emitted by gapfill deterministically — no model
  proposal required — at most once per class per scan.
- The per-class coverage state is computed once, purely, and shared with
  `class-coverage-floor`.
- Re-hunt tasks are ordinary gapfill tasks: deduped, persisted before the round
  that hunts them, validated, terminal-cell-respecting.

**Non-Goals:**
- No change to the gapfill round cap, the yield bar, or the exploratory
  injection formula; no per-class sink sweeps; no dependency change.
- No forced post-loop pass and no zero-candidate report marking — those are
  `class-coverage-floor`'s, built on the computation defined here.
- No ledger schema change (see "Surface" below).

## The shared computation (the one definition)

`class_coverage_state` — a pure helper beside `cell_key` / `dedup_new_tasks` /
`loop_stop_reason` in `src/quarry_workflows/coverage_loop.py`, unit-tested in
`tests/unit/test_coverage_loop.py`. Both changes read it; the floor change cites
this section by path
(`openspec/changes/class-neutral-gap-rehunt/design.md`, "The shared computation").

Inputs (all workflow accumulators, no I/O):
- `requested_classes` — `scan.profile.vuln_classes`;
- `candidates` — the accumulated candidate set as it stands at the read point
  (post-DEDUP);
- `finals` — promoted `FinalFinding`s;
- `needs_proof` — the `needs_proof_findings` retentions.

Output, per requested class: a frozen record with `vuln_class`,
`candidate_count`, `surviving_count`.

- **`candidate_count`** — candidates of the class in the accumulated set,
  counted **before validation verdicts and before tier discounting**. Every
  emitter counts: hunt tasks, deterministic sweeps, the live-exploitation track
  — all enter the same accumulator and the same validation path. A class whose
  only candidates are discounted model judgments is **not** at zero; that is
  the tier mechanism's business. (The brief's recommendation said "produced by
  hunt tasks"; sweeps are included because excluding them would force-pass
  classes the sweep already examined — the guarantee is about examination, and
  a sweep is examination.)
- **`surviving_count`** — final findings of the class plus needs-proof
  retentions of the class. Only zero vs non-zero is ever read, so a finding
  present in both lists is harmless. Candidates that failed validation or were
  budget-skipped count as not surviving: both leave the class without surviving
  signal, and the re-hunt is bounded to once per class per scan.

Derived predicates (prose, not extra state):
- `zero_candidate` ⇔ `candidate_count == 0` — the **floor's** trigger;
- `no_survivors` ⇔ `candidate_count > 0` and `surviving_count == 0` — the
  all-refuted/dropped case;
- `class_gap` ⇔ `zero_candidate` or `no_survivors` — the **re-hunt's** trigger.

Rejected alternatives: counting only promoted finals (would re-hunt classes
with live unvalidated candidates and double-spend); deriving gaps from ledger
cells (cells do not exist for never-hunted classes — exercised; and cell
coverage is tier-filtered, which is exactly what the floor must not read).

## Where this change fires

At each round's GAPFILL edge, before the `gapfill-coverage` activity call, the
workflow (pure code, sandbox-safe):

1. computes `class_coverage_state` from the accumulators;
2. derives the class-gap list with a second pure helper `class_rehunt_gaps`
   (same module): requested classes in `class_gap` state, minus
   - classes already re-hunted this scan — a task with the re-hunt's
     deterministic id exists in `all_agent_tasks` (once per class per scan;
     reads persisted state, so it survives resume);
   - classes excluded by a `vuln_class` scope exclusion (the hunt fan-out would
     drop the task before launch — minting it would be wasted emission);
   - classes whose class-wide cell key `(".", C, "gapfill")` already appears
     among `all_agent_tasks`' `cell_key`s (`dedup_new_tasks` would drop the
     task — the mechanism never emits what dedup would drop);
3. passes the class values to the activity as a new trailing input `class_gaps`
   (requested-class order, deterministic).

`gapfill_impl` prepends one re-hunt task per class gap — ahead of hunter gaps,
model-proposed gaps, and exploratory investigations — then the existing pipeline
runs unchanged: exploratory injection appends after the base tasks (its count
formula is untouched; it scales with pass size as today), the terminal-cell
filter applies to re-hunt tasks as to every gapfill task, and the binary-analysis
enrichment is idempotent. The emission is independent of the model result: a
silent or failed gapfill agent still yields the class re-hunts. If the whole
activity fails, the workflow's existing `gapfill.failed` path keeps the scan
alive and the class remains unhandled — the floor backstop covers it.

The workflow appends a `gapfill.class_rehunt` event per returned re-hunt task
(identified by its deterministic id). Tasks then flow through the existing
`dedup_new_tasks` → `save_agent_task` persistence → next-round hunt path,
stamped `round_index = N+1` like every gapfill task.

**Rejected — workflow-side emission.** Minting re-hunts directly in the workflow
(like `build_feedback_tasks`) would bypass the activity's terminal-cell filter
and duplicate its dedup logic; keeping emission inside gapfill keeps one
terminal-filter site and makes "gapfill re-hunts on its own" literally true.

## Cells, sources, ids

- `source="gapfill"` — re-hunts are gapfill emissions, so the existing
  requirement "Gapfill re-queues under-covered cells" holds without
  modification, and `compute_cell_coverage`'s `gapfill_hunted` marking applies:
  a class-wide cell left uncovered after its re-hunt becomes
  `terminal_uncovered` under credibility, exactly as the tier mechanism intends.
- `scope="."` — one class-wide task per class gap (the repo-root convention
  `emit_agent_tasks` uses when no subsystem scope exists). Whether the class was
  hunted in some scopes or never hunted at all, the re-hunt re-examines the whole
  repository for the class. Per-scope re-hunts were rejected: they cost N tasks
  per class and re-hunt cells that may already be terminal.
- id = `sha256(f"class-rehunt|{scan_id}|{class}".encode()).hexdigest()[:32]` —
  the `build_authz_hunt_tasks` precedent (`src/quarry_activities/authz_matrix.py`):
  deterministic, replay-stable, unique per scan+class. `task_name` =
  `class-rehunt-<class>`. `task_prompt` is a deterministic f-string nudge naming
  the class and the gap kind; no template rendering in the constructor
  (`hunt_impl` renders the class template from `vuln_class`).
- Dedup survival: the class-wide key `(".", C, "gapfill")` is distinct from every
  scoped recon/gapfill/feedback key (exercised), and `class_rehunt_gaps` excludes
  it when already present. The once-per-scan id guard blocks a second emission
  even when a model-proposed class-wide gap made the cell terminal.

## Terminal cells

The re-hunt does **not** override `terminal_uncovered`. It is a gapfill re-hunt;
the tier-aware requirement excludes terminal cells from further gapfill
re-hunts, and the existing filter in `gapfill_impl` drops a re-hunt whose
normalized `(scope, class)` cell is terminal (exercised: a model gap targeting a
terminal cell is dropped). A class whose class-wide cell is terminal therefore
gets no re-hunt; if it is still at zero candidates at loop end, the floor change
decides its fate (its design records the same respect for terminal cells).

## Ordering and cost

- Returned-list order: class re-hunts, hunter gaps, model gaps, exploratory
  investigations. Class gaps are directly actionable and cheaper to scope than
  free-form exploration, so they lead the pass.
- Worst case: **one re-hunt task per requested class per scan** — at most 21
  tasks for the full `VulnerabilityClass` enum (21 members, verified). A re-hunt
  is hunted in the round after emission; one minted at the final round's edge is
  hunted by `class-coverage-floor`'s forced round if the loop stops before that
  round runs (or recorded `class_rehunt_unhunted` on a budget stop) — see that
  change's design. The re-hunt itself adds no rounds; the round cap and yield bar
  are untouched. Together with the floor (which never mints a forced task for a
  class this mechanism re-hunted), the two changes add at most one extra hunt task
  per requested class per scan in total.

## Surface

- Event: `gapfill.class_rehunt`, payload `vuln_class`, `task_id`, `gap_kind` ∈
  {`zero_candidates`, `no_survivors`}. Appended workflow-side, in emission order.
- Persisted: the task row itself (`source`, deterministic id, `task_name`,
  `round_index`) via the existing `save_agent_task` path.
- **No ledger gap-kind field.** The earlier proposal grew the ledger with a gap
  kind; rejected: the ledger's cells already record occupancy, the gap kind is a
  property of the emission decision, and the event carries it. A schema +
  activity-input seam for information already recorded elsewhere is not worth
  its audit surface.

## Relation to the existing requirements

- "Gapfill re-queues under-covered cells": re-hunts are emitted with
  `source="gapfill"` at the gapfill edge, hunted in the following round, and
  their candidates pass validation — the requirement's every clause holds.
- "Tier-aware coverage threshold with terminal uncovered state": respected, not
  overridden (see "Terminal cells"). Re-hunt tasks mark cells gapfill-hunted, so
  the terminal state's "hunted once without a corroborated finding" precondition
  works for class-wide cells exactly as for scoped ones.
- "Gapfill injects unconstrained exploratory investigations": unchanged; the
  injection still appends a bounded fraction after the base tasks.
- "Focus and exclusion drops before fan-out": `class_rehunt_gaps` skips excluded
  classes at emission, so the mechanism never mints a task the guard would drop.

## Resume and replay

Re-hunt ids are deterministic; the activity's output is recorded in workflow
history; tasks are persisted before the round that hunts them (the existing
ADR-D3 path). On resume, `all_agent_tasks` reloads from the DB, so the
once-per-scan id guard and the cell-key guard see prior re-hunts and emit nothing
new. The integration replay test pattern
(`test_multi_round_history_replays_deterministically`) extends to a history
containing re-hunt rounds.

## Structural constraint

The round loop is re-architected into a streaming pipeline right behind this
lane (`codebase-cruft-purge`). All new logic lives in pure helpers beside those
in `coverage_loop.py` (`class_coverage_state`, `class_rehunt_gaps`) and in
`gapfill_impl`'s emission block, each with unit tests; the workflow wiring is
the minimum those helpers need (compute, pass, append events). The streaming
change moves the wiring, not the helpers.