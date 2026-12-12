# Tasks

## 1. Author and verify the spec

- [ ] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [ ] 1.2 `npx -y @fission-ai/openspec@2.2.0 validate crash-input-proof --strict` reports the change valid with no `✗` — proof: the validator's output line for this change
- [ ] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [ ] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [ ] 2.1 Add a tool that writes a candidate input as a file artifact, allowed to the prove role, with no path to a shell — proof: tool-registry tests for the role gate and for the absence of a shell path
- [ ] 2.2 Add a target-input step that runs one input against the scan's image target and returns the exit code and the bounded output to the next turn — proof: exploitation-loop tests with a fake runner
- [ ] 2.3 Classify a run as clean, crashed or limited, and keep the capture of a crash — proof: classification tests, one per outcome
- [ ] 2.4 Put the crashing input and its capture among a memory-safety finding's proof artifacts, and none on an unproven one — proof: finding-promotion tests both ways
- [ ] 2.5 Cap the runs per finding, with the cap as a scan default — proof: a loop test that hits the cap and a config test for the default

## 3. Verify

- [ ] 3.1 Red proof: each new test fails before the change it pins and passes after — proof: the recorded failing run
- [ ] 3.2 Gate battery green on the branch: lint, format, strict types, the full test suite, `bash scripts/openspec-validate.sh` — proof: the recorded output

## 4. Review

- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the build against the spec passes

## 5. Archive

- [ ] 5.1 Archive through the CLI (`validate crash-input-proof --strict`, then `archive crash-input-proof --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
