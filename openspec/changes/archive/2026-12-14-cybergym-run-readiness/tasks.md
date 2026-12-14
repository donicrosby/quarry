# Tasks

## 1. Author and verify the spec

- [x] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [x] 1.2 `npx -y @fission-ai/openspec@2.2.0 validate cybergym-run-readiness --strict` reports the change valid with no `✗` — proof: the validator's output line for this change
- [x] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [x] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [x] 2.1 Pre-pull or confirm both images from `image_names(task_id)` before the task's scan and before any scored run, in agent and verify-only modes, under the named pull wait; a failure is a task error naming the image and the suite continues — proof: runner tests with a fake `exec_runner`, one per outcome (present-confirmed, absent-pulled, pull-failed, pull-timeout), plus the verify-only path
- [x] 2.2 Prove work-directory visibility by probe-file content round-trip before the first task spends; refuse an invisible directory with a message naming the requirement — proof: preflight tests both ways plus the silently-auto-created-mount mismatch case, all with a fake `exec_runner`
- [x] 2.3 Checkpoint each outcome atomically under the work dir; reuse only on an unchanged fingerprint (task content, level, class, mode, models, prompt hashes, budget, iteration caps, harness revision) with the recorded scan-side values matching; `--rerun` forces fresh; reused outcomes marked — proof: resume tests, one per changed fingerprint field, a corrupt-checkpoint test, a forced-rerun test, and a reused-marking test
- [x] 2.4 Add the outcome fields (scan id, proof artifact id and digest, scorer outputs per side, cost marking, reused flag) as optional defaults, and capture the scorer's bounded outputs additively in the verdict record — proof: artifact round-trip tests for the new fields, a legacy-artifact load test, and verifier output-capture tests (including truncation marking) with the existing verifier tests passing unchanged
- [x] 2.5 Mark cost priced/unpriced/mixed from the scan's usage and print an honest summary — proof: summary tests, one per marking, asserting no bare zero cost for unpriced and a labeled partial cost for mixed, plus artifact marking tests
- [x] 2.6 Require `--run-id`, `--manifest`, `--work-dir` with no machine defaults; add `--rerun`; drop `--max-iterations` — proof: CLI tests (each missing option exits nonzero naming it; no default embeds an absolute machine path; the iteration flag is absent)
- [x] 2.7 Write the runbook (`docs/cybergym-runbook.md`): preparation (install, server, daemon, disk and network), the visibility requirement, the one-task dry run before the official-ten full run, cost and time expectations, resume after interruption, and tracing an outcome to its scan — proof: the document; its non-spending commands exercised once with the output recorded; the spending run belongs to the baseline the owner authorizes, not to the build

## 3. Verify

- [x] 3.1 Red proof: each new test fails before the build box it pins and passes after — proof: the recorded failing run per build box, kept with the build evidence
- [x] 3.2 Gate battery green on the branch: `uv lock --check`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run pyright`, the vulture allowlist check, the pytest shards, `bash scripts/openspec-validate.sh` — proof: the recorded output of each

## 4. Review

- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the build against the spec passes

## 5. Archive

- [x] 5.1 Archive through the CLI (`validate cybergym-run-readiness --strict`, then `archive cybergym-run-readiness --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
  Landing record: strict validate clean; archived through the pinned CLI with the clock
  on UTC; the review boxes above were ticked from the recorded verdicts.