# Tasks: class-coverage-floor

- Implementation order: builds after `class-neutral-gap-rehunt`; the shared
  computation's only build site is that change's task 3.2, cited below. Both
  land together.

## 1. Author
- [x] 1.1 Author the two deltas (`specs/coverage-ledger-and-gapfill/spec.md`, `specs/hunt-stage/spec.md`), `proposal.md`, and `design.md` citing the shared computation by path — proof: the files in this change directory; requirement headers match the deltas; every cited existing symbol verified against `src/`.

## 2. Verify the spec
- [x] 2.1 `npx -y @fission-ai/openspec@2.2.0 validate class-coverage-floor --strict` reports the change valid with no `✗` — proof: the validator's own output line for this change.
- [x] 2.2 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree.
- [x] 2.3 Prove the fold in a scratch copy outside the worktree: archive `class-neutral-gap-rehunt` then this change with the pinned CLI (clock pinned to UTC), then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output (shared with `class-neutral-gap-rehunt` task 2.3).

## 3. Build
- [x] 3.1 Characterization test `tests/integration/test_iterative_coverage_loop.py::test_zero_class_no_floor_today_characterization`: a scan whose requested class ends at zero candidates completes with no forced task, no `class_coverage_floor` event, and a coverage section that prints "Full coverage" when skipped rows are empty — proof: `env -u UV_PROJECT_ENVIRONMENT uv run pytest tests/integration/test_iterative_coverage_loop.py -k characterization` passes before the change and fails once tasks 3.5–3.6 land (the red proof), then is inverted.
- [x] 3.2 Consume the shared computation: the floor trigger reads `class_coverage_state` built in `class-neutral-gap-rehunt` task 3.2 (`candidate_count == 0` projection) — proof: `git grep -n 'def class_coverage_state' src/` returns exactly one definition; `tests/unit/test_coverage_loop.py::test_forced_floor_reads_zero_candidate_projection` green. No second implementation.
- [x] 3.3 Implement `forced_class_hunt_gaps` (decision order: excluded → re-hunt branch [hunted → `class_rehunt_exhausted`; minted-unhunted → drive on non-budget, `class_rehunt_unhunted` on budget] → terminal class-wide cell → force), the hunted-vs-minted re-hunt distinction (resume-stable), and `build_forced_class_hunt_tasks` (deterministic id `sha256("forced-class-hunt|<scan_id>|<class>")[:32]`, `scope="."`, `source="forced-class-hunt"`, `task_name`, `created_at` passed in) in `src/quarry_workflows/coverage_loop.py` — proof: `tests/unit/test_coverage_loop.py::test_forced_gaps_skip_excluded_rehunted_terminal`, `::test_forced_gaps_distinguish_hunted_vs_minted_rehunt`, `::test_forced_task_shape_and_deterministic_id`, `::test_forced_once_per_scan` green.
- [x] 3.4 Add the knob `forced_class_hunt_max_rounds` (default 1) to `RunScanInput`, `ScanDefaultsConfig` (`src/quarry/panel_config.py`), and the API resolution (`src/quarry_server/routers/scans.py`) — proof: the config/API unit tests naming `forced_class_hunt_max_rounds` green (default and override).
- [x] 3.5 Wire the post-loop floor in `src/quarry_workflows/run_scan.py`: decide on non-budget stops (including a loop that never ran), persist forced tasks before the forced round, drive any minted-but-unhunted re-hunt in the forced round (same id, no re-mint; a loop-done resume re-drives no re-hunt hunted in a prior run), record `class_rehunt_unhunted` on a budget stop, run the forced round through `_run_round`, retry failed forced hunts within the knob, append `class_coverage_floor` events — proof: `tests/integration/test_iterative_coverage_loop.py::test_floor_fires_after_convergence`, `::test_floor_fires_at_round_cap`, `::test_floor_skipped_on_budget`, `::test_floor_drives_minted_unhunted_rehunt`, `::test_floor_budget_marks_minted_rehunt_unhunted`, `::test_floor_not_fired_when_all_classes_covered`, `::test_floor_retry_within_knob`, `::test_floor_resume_no_duplicate_forcing`, `::test_floor_post_loop_resume_does_not_redrive_rehunt`, `::test_forced_round_replays_deterministically` green.
- [x] 3.6 Honest accounting: `class_coverage_skipped_records` helper + `record_coverage` wiring (`src/quarry_workflows/coverage_stage.py`), threading the hunted-task-id set into `skipped_task_records` so never-hunted tasks are not labelled "no finding from hunt agent" (defaulted keyword keeps existing direct callers green) + report rendering — proof: `tests/unit/test_coverage_activity.py::test_class_level_skipped_rows_for_zero_classes`, `::test_never_hunted_task_row_not_no_finding`, `tests/unit/test_detection_gap_fixes.py` stays green, `tests/golden/test_coverage_report.py` stays green, and a report test asserting the reason tokens (incl. `class_rehunt_unhunted`) render under `### Skipped coverage` and "Full coverage" is absent while a requested class is at zero.
- [x] 3.7 Extend the `AgentTask.source` literal with `forced-class-hunt` (`src/quarry/schemas.py`) — proof: `tests/unit/test_coverage_activity.py::test_forced_source_round_trips_persistence` (save/load via `QuarryRepository`) and `::test_forced_source_not_gapfill_hunted` (`compute_cell_coverage`) green; no migration needed (string column).

## 4. Review
- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the build passes

## 5. Archive
- [ ] 5.1 Archive through the CLI: `npx -y @fission-ai/openspec@2.2.0 validate class-coverage-floor --strict` then `archive class-coverage-floor --yes` — proof: the CLI's `Change 'class-coverage-floor' archived as …` line and `openspec: OK` after (performed by the landing, which ticks the review boxes once both verdicts are PASS).
