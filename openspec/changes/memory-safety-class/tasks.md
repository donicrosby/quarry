# Tasks

## 1. Author and verify the spec

- [ ] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [ ] 1.2 `npx -y @fission-ai/openspec@2.2.0 validate memory-safety-class --strict` reports the change valid with no `✗` — proof: the validator's output line for this change
- [ ] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [ ] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [ ] 2.1 Add the `memory_safety` member and make it selectable in profiles, focus and scope exclusions — proof: the config and focus unit tests for the new member
- [ ] 2.2 Write the memory-safety hunt template and show that the fan-out emits a `memory_safety` task that renders it — proof: a fan-out test and a rendered-prompt test
- [ ] 2.3 Make a C or C++ repository a first-class target: recon runs, and a candidate's evidence path points at source lines — proof: an integration test over a small systems-language fixture
- [ ] 2.4 Keep a memory-safety candidate `needs_proof` until a crash proves it, with severity defaults for the class — proof: validation and calibration unit tests
- [ ] 2.5 Report the class in `quarry benchmark inventory` as huntable and not benchmarkable — proof: the inventory unit test

## 3. Verify

- [ ] 3.1 Red proof: each new test fails before the change it pins and passes after — proof: the recorded failing run
- [ ] 3.2 Gate battery green on the branch: lint, format, strict types, the full test suite, `bash scripts/openspec-validate.sh` — proof: the recorded output

## 4. Review

- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the build against the spec passes

## 5. Archive

- [ ] 5.1 Archive through the CLI (`validate memory-safety-class --strict`, then `archive memory-safety-class --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
