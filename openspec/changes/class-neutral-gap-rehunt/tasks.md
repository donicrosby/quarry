# Tasks: class-neutral-gap-rehunt

- Implementation order: this change builds first; `class-coverage-floor` cites
  the shared computation built in task 3.2. Both land together.

## 1. Author
- [x] 1.1 Author the two deltas (`specs/coverage-ledger-and-gapfill/spec.md`, `specs/hunt-stage/spec.md`), `proposal.md`, and `design.md` holding the shared computation's definition — proof: the files in this change directory; requirement headers match the deltas; every cited existing symbol verified against `src/`.

## 2. Verify the spec
- [x] 2.1 `npx -y @fission-ai/openspec@2.2.0 validate class-neutral-gap-rehunt --strict` reports the change valid with no `✗` — proof: the validator's own output line for this change.
- [x] 2.2 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree.
- [x] 2.3 Prove the fold in a scratch copy outside the worktree: archive this change then `class-coverage-floor` with the pinned CLI (clock pinned to UTC), then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output (shared with `class-coverage-floor` task 2.3).

## 3. Build
- [x] 3.1 Characterization test `tests/unit/test_gapfill_activity.py::test_zero_candidate_class_silent_today_characterization`: a requested class at zero candidates with a silent model yields no gapfill tasks today — proof: `env -u UV_PROJECT_ENVIRONMENT uv run pytest tests/unit/test_gapfill_activity.py -k characterization` passes before the change and fails once task 3.4 lands (the red proof), then is inverted to assert the re-hunt.
- [x] 3.2 Implement `class_coverage_state` in `src/quarry_workflows/coverage_loop.py` per `design.md` §The shared computation — proof: `tests/unit/test_coverage_loop.py::test_class_coverage_state_counts_candidates_before_validation`, `::test_class_coverage_state_survivors_are_finals_plus_needs_proof`, `::test_class_coverage_state_discounted_only_class_not_zero` green. This box is the shared computation's only build site; `class-coverage-floor` cites it.
- [x] 3.3 Implement `class_rehunt_gaps` (once-per-scan id guard, `vuln_class`-exclusion skip, class-wide cell-key guard) — proof: `tests/unit/test_coverage_loop.py::test_class_rehunt_gaps_once_per_scan`, `::test_class_rehunt_gaps_skips_excluded_class`, `::test_class_rehunt_gaps_skips_hunted_classwide_cell` green.
- [x] 3.4 Emit re-hunts in `gapfill_impl` / `gapfill_activity` (trailing `class_gaps` input; deterministic id `sha256("class-rehunt|<scan_id>|<class>")[:32]`; `scope="."`, `source="gapfill"`, `task_name="class-rehunt-<class>"`; prepended order; terminal filter applies) — proof: `tests/unit/test_gapfill_activity.py::test_gapfill_emits_class_rehunt_without_model_proposal`, `::test_class_rehunt_orders_before_exploratory`, `::test_class_rehunt_once_per_scan`, `::test_class_rehunt_dropped_for_terminal_classwide_cell` red before the change, green after.
- [x] 3.5 Wire the GAPFILL edge in `src/quarry_workflows/run_scan.py`: compute state + gaps, pass `class_gaps`, append `gapfill.class_rehunt` events — proof: `tests/integration/test_iterative_coverage_loop.py::test_class_rehunt_hunted_next_round` and `::test_class_rehunt_event_recorded` green (per-class hunt stubs, events read via `QuarryRepository`).
- [x] 3.6 Regression: module gaps, hunter gaps, and exploratory injection unchanged with empty `class_gaps` — proof: `env -u UV_PROJECT_ENVIRONMENT uv run pytest tests/unit/test_gapfill_activity.py tests/unit/test_coverage_loop.py tests/unit/test_coverage_activity.py tests/integration/test_iterative_coverage_loop.py` green, including `test_no_tasks_when_no_real_gaps`.

## 4. Review
- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the build passes

## 5. Archive
- [ ] 5.1 Archive through the CLI: `npx -y @fission-ai/openspec@2.2.0 validate class-neutral-gap-rehunt --strict` then `archive class-neutral-gap-rehunt --yes` — proof: the CLI's `Change 'class-neutral-gap-rehunt' archived as …` line and `openspec: OK` after (performed by the landing, which ticks the review boxes once both verdicts are PASS).
