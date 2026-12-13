# Change: class-neutral-gap-rehunt

## Why

Gapfill emits only what a model wrote: hunter self-reported gaps and the gapfill
agent's proposed gaps (`gapfill_impl`). Its comment is explicit — "We do NOT
force a synthetic floor of re-hunts per class". A class-shaped gap — a requested
class with zero candidates, or whose candidates all died without a survivor — is
recoverable only if the model notices and correctly phrases it. In scan
`ebdafaba` (vulnerable-fastapi, focus secrets / idor / command_injection / ssrf)
ssrf received no hunt candidates and gapfill never re-queued it.

The tree has deterministic sweeps for a few classes and a tier-aware ledger with
terminal cells, but nothing computes a gap per requested class:
`compute_cell_coverage` creates cells only for hunted tasks, and
`loop_stop_reason` has no class-state input. Class recovery still rests on one
model roll. This change makes class gaps first-class: computed from the scan's
own candidate state, resolved by a class-scoped re-hunt ahead of free-form
investigations.

## What Changes

- A pure helper `class_coverage_state` beside the existing helpers in
  `src/quarry_workflows/coverage_loop.py` computes, per requested class, the
  candidate count (before validation verdicts and before tier discounting) and
  the surviving count (final findings plus needs-proof retentions). This is the
  one computation both this change and `class-coverage-floor` read; its
  definition lives in this change's `design.md`.
- At the GAPFILL edge the workflow derives class gaps (zero candidates, or no
  surviving candidate) and passes them to the gapfill activity, which emits one
  class-scoped re-hunt task per class gap — deterministically, ahead of
  hunter-reported, model-proposed, and exploratory investigations, at most once
  per requested class per scan.
- Re-hunt tasks carry `source="gapfill"`, class-wide scope `"."`, and a
  deterministic id; they pass `dedup_new_tasks`, the terminal-cell filter, and
  the next round's hunt / validation like any gapfill task.
- A `gapfill.class_rehunt` event records each emitted re-hunt (class, task id,
  gap kind). Module/file gaps keep model-proposed and exploratory investigations.
- The sibling change `class-coverage-floor` consumes the same computation after
  the loop stops: a requested class still at zero candidates that this mechanism
  never handled gets one forced pass there. A class this change re-hunted is not
  forced again. The two changes land together.

## Impact

- **Specs**: `coverage-ledger-and-gapfill` (ADDED: "Gapfill distinguishes class
  gaps from module gaps"), `hunt-stage` (ADDED: "Gapfill-triggered class
  re-hunt"). No existing requirement is modified: re-hunts are gapfill emissions
  with `source="gapfill"`, so "Gapfill re-queues under-covered cells" holds
  unchanged, and the terminal-cell filter of "Tier-aware coverage threshold with
  terminal uncovered state" is respected, not overridden.
- **Code**: `src/quarry_workflows/coverage_loop.py` (pure helpers),
  `src/quarry_activities/gapfill.py` (class-gap input + deterministic emission),
  `src/quarry_workflows/run_scan.py` (minimal wiring at the GAPFILL edge: compute
  state, pass class gaps, append events). No source literal change here — re-hunt
  tasks reuse `source="gapfill"`.
- **Cost**: at most one re-hunt task per requested class per scan (≤ 21 for the
  full enum), hunted inside existing loop rounds — no extra rounds, no change to
  the gapfill round cap or the yield bar.
- **Non-goals**: per-class sink sweeps (the deterministic sweeps stay as they
  are); changing the gapfill round cap or yield bar; the streaming
  re-architecture of the round loop (the separate `codebase-cruft-purge` change
  queued behind this lane); making free-form investigations smarter; any
  dependency change. The forced post-loop pass and the honest zero-candidate
  marking belong to `class-coverage-floor`, not here.
