# Tasks

## 1. Author and verify the spec

- [x] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [x] 1.2 Validate this change with the pinned CLI (the `VERSION` line of `scripts/openspec-validate.sh`): `validate memory-safety-class --strict` reports the change valid with no `✗` and no `would refuse` — proof: the validator's output line for this change
- [x] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [x] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [x] 2.1 Add the `memory_safety` member to `VulnerabilityClass` and make it selectable in focus, profiles and scope exclusions (`vuln_class` kind); update the explicit class rosters and any exhaustive match — proof: `tests/unit/test_panel_config.py` (focus `memory_safety`, listed in valid classes), `tests/unit/test_scope_exclusions.py` (a `vuln_class` exclusion drops it), and the updated rosters in `tests/unit/test_benchmark_inventory.py` and `tests/unit/test_resolve_prompts.py`; `uv run pyright` clean on any exhaustive `match`
- [x] 2.2 Write `prompts/hunt/memory_safety.1.0.0.j2` (C/C++ source-to-sink memory-safety guidance, attribution header if adapted) and show the fan-out emits a `memory_safety` task that renders it rather than the generic fallback — proof: `tests/unit/test_emit_agent_tasks.py` (a `memory_safety` task per scope) and `tests/unit/test_hunt_template_routing.py` / `tests/unit/test_hunt_prompt.py` (renders the dedicated template); add the class to the `tests/unit/test_resolve_prompts.py` roster
- [x] 2.3 Make a C or C++ repository a first-class target: recon yields an `ArchitectureDoc` and `memory_safety` tasks, and a candidate's evidence path points at source lines — proof: a new integration test over a small C fixture (a `tmp_path` C repo with a `Makefile`), extending the pattern of `tests/integration/test_recon_workflow.py` and `tests/unit/test_recon_build_commands.py`
- [x] 2.4 Keep a memory-safety candidate `needs_proof` until a crash proves it, inheriting the existing severity posture (raw severity retained; no new per-class default) — proof: `tests/unit/test_validate_activity.py` / `tests/unit/test_validation_activity.py` (a static-only `memory_safety` candidate is retained `needs_proof` even when the validator returns `validated`; a demonstrated crash promotes) and `tests/unit/test_calibrate_hard_caps.py` (the `static-only-no-critical` cap)
- [x] 2.5 Report the class in `quarry benchmark inventory` as huntable and not benchmarkable — proof: `tests/unit/test_benchmark_inventory.py` asserts the `memory_safety` row has `hunt_template=True` and `benchmarkable=False` until a ground-truth fixture exists

## 3. Verify

- [x] 3.1 Red proof: each new test fails before the change it pins and passes after — proof: the recorded failing run (template-routing falls back to generic before 2.2; promotion test promotes on static reading before 2.4; inventory roster/count fails before 2.1/2.5)
  - recorded: pre-change runs are in the build evidence (`red-1-memory-safety-unit.txt`, `red-pre-change.txt`, `red-behavioral.txt`); the class and the crash gate do not exist on the base commit, so those tests fail at import/attribute resolution, and the template is absent (`TemplateNotFoundError`).
- [x] 3.2 Gate battery green on the branch: `uv lock --check`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run python scripts/prompt_lint.py src` (a prompt is touched), `uv run pyright`, `uvx --from 'vulture==2.16' vulture src ci/vulture_allowlist.py --min-confidence 60`, the pytest shards, and `bash scripts/openspec-validate.sh` — proof: the recorded output
  - recorded: `uv lock --check` resolved; ruff check/format clean (551 files formatted); prompt_lint OK; pyright 0 errors; vulture rc=0; openspec: OK (73 passed / 0 failed); `tests/unit` + `tests/golden` 3089 passed, 8 skipped; `tests/integration` 319 passed, 13 skipped, 8 failed — the 8 are sandbox-fork failures (`Cannot fork`, RLIMIT_NPROC=64 against a busy host uid) reproduced unchanged on the pre-change base commit, recorded in the build evidence (`sandbox-fork-preexisting.txt`, `probe-nproc.txt`).

## 4. Review

- [x] 4.1 Independent review of the spec passes
- [x] 4.2 Independent review of the build against the spec passes

Review record: the spec review passed. The build review and the security review each required changes; the round was fixed and an independent second review passed on the fixed tip, with the whole suites run, covering every required finding of both reviews.

## 5. Archive

- [x] 5.1 Archive through the CLI (`validate memory-safety-class --strict`, then `archive memory-safety-class --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
