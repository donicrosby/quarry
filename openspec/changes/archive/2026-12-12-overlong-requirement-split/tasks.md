# Tasks: Split the six overlong main-spec requirements

## 1. Author the split
- [x] 1.1 Extract each overlong requirement block verbatim from the main spec
- [x] 1.2 Author REMOVED + ADDED deltas for the six capabilities (bodies ≤500 chars, every existing scenario carried verbatim)
- [x] 1.3 Sweep old-header references; carry or name each hit in the proposal
- [x] 1.4 Author proposal.md (Why / What Changes / Impact / Non-goals + sweep) and design.md (obligation ledger)

## 2. Verify
- [x] 2.1 `npx -y @fission-ai/openspec@2.2.0 validate overlong-requirement-split --strict` — no failures, no warnings
- [x] 2.2 Prove the fold in a scratch copy: archive through the CLI, compare each folded spec with main, `validate --specs --strict` clean

## 3. Land
- [x] 3.1 Archive through the CLI (`npx -y @fission-ai/openspec@2.2.0 archive overlong-requirement-split --yes`), then `validate --all --strict` clean — archived through the CLI in this landing