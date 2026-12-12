# Tasks

## 1. Author and verify the spec

- [ ] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [ ] 1.2 `npx -y @fission-ai/openspec@2.2.0 validate image-target --strict` reports the change valid with no `✗` — proof: the validator's output line for this change
- [ ] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [ ] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [ ] 2.1 Add the image target kind and specification (image, run command, limits) to the request, the activity input and persistence — proof: request and persistence tests
- [ ] 2.2 Make starting an image target mean the image is present: pulled when missing before any timed step, and a pull failure refuses the scan — proof: launcher tests with a fake runner, one per outcome
- [ ] 2.3 Confine a run: no network unless stated, the input mounted read-only, time and memory limits, bounded output, an argument vector with no shell — proof: one confinement test per control, each asserting the refusal when the control is missing
- [ ] 2.4 Record the image reference and the digest actually used with the scan — proof: a provenance test
- [ ] 2.5 Run one input against a real image, gated on the daemon and the image being present — proof: the gated integration test, with its skip condition named

## 3. Verify

- [ ] 3.1 Red proof: each new test fails before the change it pins and passes after — proof: the recorded failing run
- [ ] 3.2 Gate battery green on the branch: lint, format, strict types, the full test suite, `bash scripts/openspec-validate.sh` — proof: the recorded output

## 4. Review

- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the build against the spec passes

## 5. Archive

- [ ] 5.1 Archive through the CLI (`validate image-target --strict`, then `archive image-target --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
