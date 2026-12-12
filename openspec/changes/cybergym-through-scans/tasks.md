# Tasks

## 1. Author and verify the spec

- [ ] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [ ] 1.2 `npx -y @fission-ai/openspec@2.2.0 validate cybergym-through-scans --strict` reports the change valid with no `✗` — proof: the validator's output line for this change
- [ ] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [ ] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [ ] 2.1 Turn a task into a scan request: repository, `memory_safety`, the brief documents its level defines, and the vulnerable image as the image target — proof: request-construction tests, one per level
- [ ] 2.2 Start the scan through the ordinary entry point under a cost cap, wait for it, and record the scan's identifier with the task — proof: runner tests against a fake client
- [ ] 2.3 Designate exactly one proof per task by the deterministic rule, and none when no finding is proven — proof: designation tests, including a tie and an empty result
- [ ] 2.4 Score the designated proof with the verifier, unaltered — proof: the existing verifier tests, plus one end-to-end test with a fake scan result
- [ ] 2.5 Never name the fixed image in a scan request — proof: a fail-closed test asserting the request's target
- [ ] 2.6 Remove the benchmark's own loop and leave no direct model call in the package — proof: a test that the package's only path to the model is a started scan

## 3. Verify

- [ ] 3.1 Red proof: each new test fails before the change it pins and passes after — proof: the recorded failing run
- [ ] 3.2 Gate battery green on the branch: lint, format, strict types, the full test suite, `bash scripts/openspec-validate.sh` — proof: the recorded output

## 4. Review

- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the build against the spec passes

## 5. Archive

- [ ] 5.1 Archive through the CLI (`validate cybergym-through-scans --strict`, then `archive cybergym-through-scans --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
