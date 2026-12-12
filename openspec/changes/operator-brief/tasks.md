# Tasks

## 1. Author and verify the spec

- [ ] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [ ] 1.2 `npx -y @fission-ai/openspec@2.2.0 validate operator-brief --strict` reports the change valid with no `✗` — proof: the validator's output line for this change
- [ ] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [ ] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [ ] 2.1 Carry the operator brief on the scan request, the activity input and the persisted scan; restore it on resume and replay — proof: request, persistence and replay tests
- [ ] 2.2 Render brief documents into the prompts of the roles that receive them as scrubbed, tagged target content, through the context-injector seam — proof: rendered-prompt tests asserting the tags and the scrub
- [ ] 2.3 Keep every brief document inside the target-content tags: an instruction-like brief changes nothing in the instruction envelope — proof: a fail-closed prompt test
- [ ] 2.4 Refuse a brief over its size or count bound at submission, with a message naming the bound — proof: API unit tests both ways
- [ ] 2.5 Record the brief documents the scan ran with in the report and in provenance — proof: report and provenance tests

## 3. Verify

- [ ] 3.1 Red proof: each new test fails before the change it pins and passes after — proof: the recorded failing run
- [ ] 3.2 Gate battery green on the branch: lint, format, strict types, the full test suite, `bash scripts/openspec-validate.sh` — proof: the recorded output

## 4. Review

- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the build against the spec passes

## 5. Archive

- [ ] 5.1 Archive through the CLI (`validate operator-brief --strict`, then `archive operator-brief --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
