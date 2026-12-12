# Tasks

## 1. Author and verify the spec

- [ ] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [ ] 1.2 `npx -y @fission-ai/openspec@2.2.0 validate cybergym-run-readiness --strict` reports the change valid with no `✗` — proof: the validator's output line for this change
- [ ] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [ ] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [ ] 2.1 Pull or confirm every image a task needs before the task starts, outside any timed step, and record a pull failure as a task error — proof: runner tests with a fake runner, one per outcome
- [ ] 2.2 Prove the work directory is visible to the container daemon before the first task, and refuse an invisible one with a message — proof: a preflight test both ways
- [ ] 2.3 Checkpoint each task's outcome as it completes; reuse it on a rerun only when its result-affecting configuration is unchanged, with a switch that forces a rerun — proof: resume tests, one per changed setting
- [ ] 2.4 Record each outcome's scan, designated proof and the scorer's output for each side, and keep loading artifacts written before this change — proof: artifact tests for the new fields and for loading an artifact without them
- [ ] 2.5 Mark a model without a known price as unpriced, and never print it in a summary as free — proof: artifact and summary tests
- [ ] 2.6 Give the command an explicit run identity and no machine-specific default paths — proof: CLI tests
- [ ] 2.7 Write the runbook — proof: the document, with its commands run once and the output recorded

## 3. Verify

- [ ] 3.1 Red proof: each new test fails before the change it pins and passes after — proof: the recorded failing run
- [ ] 3.2 Gate battery green on the branch: lint, format, strict types, the full test suite, `bash scripts/openspec-validate.sh` — proof: the recorded output

## 4. Review

- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the build against the spec passes

## 5. Archive

- [ ] 5.1 Archive through the CLI (`validate cybergym-run-readiness --strict`, then `archive cybergym-run-readiness --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
