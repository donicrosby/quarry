# Tasks

Build groups 3–5 share the LiteLLM client's dispatch path and land in order on one
branch: each group fast-forwards onto the previous group's tip, and group 5 follows
group 4. A build's proof is the whole suites, never the files it touched: all of
`tests/unit` and `tests/golden` (`-n 4`), then all of `tests/integration` serially
(`-n 0`), on the group's tip, with the counts recorded in the landing evidence;
tests are written red-first; `pre-commit run --all-files` passes on the tip; the
publication scan over the group's range is clean. A box is ticked in the commit
that carries its work.

## 1. Author the change

- [x] 1.1 Author the proposal, design, tasks and the three deltas
  (`agent-harness`, `budget-enforcement`, `model-configuration`); proof:
  `validate model-turn-deadlines --strict` prints the change is valid with no `✗`,
  `bash scripts/openspec-validate.sh` prints `openspec: OK`, and a scratch-copy
  archive fold proves the added requirements land as intended.

## 2. Verify the spec

- [ ] 2.1 Independent review of the spec passes: every requirement verified
  against `src/` and the installed litellm, every scenario's seam named and
  drivable, the retry counts pinned to the pre-change client, the scratch fold
  re-proven; proof: the review's recorded outcome on the tip it verified.

## 3. Build: the deadline default and the timeout retry policy

- [ ] 3.1 Write the failing tests: a role with no override resolves 600 s; every
  deadline default site derives from the shared constant (no independent old-default
  literal remains); a timeout then success at the doubled cap returns in one
  iteration with no burn; two timeouts burn the iteration with corrective feedback
  and exactly two attempts (the fake counted); a persistent 429 keeps the pre-change
  attempt count; the unstructured fallback does not fire on a timeout. Proof: the
  tests fail on the pre-change tree for the stated reasons.
- [ ] 3.2 Implement the shared constants in `quarry/schemas.py`, derive all sixteen
  default sites and the new idle field's resolution path, and add the client's
  timeout policy (one retry at double the deadline, no fallback on timeout, the
  loop's burn unchanged). Proof: 3.1's tests pass.
- [ ] 3.3 Whole-suite proof on the group's tip: all of `tests/unit` and
  `tests/golden` (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts
  recorded; `pre-commit run --all-files` passes; the publication scan over the
  group's range is clean.

## 4. Build: streaming aggregation and usage

- [ ] 4.1 Write the failing tests: three content chunks aggregate into one
  `ModelResponse` with the concatenated content; reasoning deltas aggregate in
  order; tool-call deltas assemble whole by index; a final usage chunk is recorded
  as-is and unmarked; no usage chunk yields a marked estimate; a zero counter on
  non-empty text falls back to the shared heuristic, still marked; a non-streaming
  provider error keeps the pre-change behavior. Proof: the tests fail on the
  pre-change tree for the stated reasons.
- [ ] 4.2 Implement streamed dispatch (`stream=True`,
  `stream_options={"include_usage": True}`), aggregation via litellm's
  `stream_chunk_builder`, the usage provenance check and marked estimate
  (`usage_estimated` on `ModelInvocation` and `ModelResponse`), with the protocol
  and `MockModelClient` unchanged. Proof: 4.1's tests pass.
- [ ] 4.3 Whole-suite proof on the group's tip: all of `tests/unit` and
  `tests/golden` (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts
  recorded; `pre-commit run --all-files` passes; the publication scan over the
  group's range is clean.

## 5. Build: the two deadlines and the abort

- [ ] 5.1 Write the failing tests: a stream completing within both deadlines
  returns normally and closes; a mid-stream silence past the idle deadline aborts,
  closes (the fake's close recorded) and fails as a timeout; a stream still
  producing at the total deadline aborts, closes and fails as a timeout; before the
  first chunk only the total deadline bounds the wait; a deadline failure retries
  once at the doubled total then burns the iteration. Proof: the tests fail on the
  pre-change tree for the stated reasons.
- [ ] 5.2 Implement the reader-thread/queue deadline watcher (idle between chunks
  after the first, total over the attempt), abort-and-close on either deadline, and
  the timeout raising that enters the retry policy; the retry attempt doubles the
  total and keeps the idle. Proof: 5.1's tests pass.
- [ ] 5.3 Whole-suite proof on the group's tip: all of `tests/unit` and
  `tests/golden` (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts
  recorded; `pre-commit run --all-files` passes; the publication scan over the
  group's range is clean.

## 6. Independent reviews

- [ ] 6.1 Independent review of the deadline default and retry policy passes: the
  whole suites re-run independently on the group's tip, counts recorded, and
  `tasks.md` checked against the diff both ways.
- [ ] 6.2 Independent review of streaming aggregation and usage passes: the whole
  suites re-run independently on the group's tip, counts recorded, and
  `tasks.md` checked against the diff both ways.
- [ ] 6.3 Independent review of the two deadlines passes: the whole suites re-run
  independently on the group's tip, counts recorded, and `tasks.md` checked
  against the diff both ways.

## 7. Land and archive

- [ ] 7.1 Archive through the CLI on the landing branch:
  `validate model-turn-deadlines --strict`, then `archive model-turn-deadlines --yes`
  (clock pinned to UTC), the store gate prints `openspec: OK` after the archive, and
  the `AGENTS.md` model-layer row named in the proposal is applied. Proof: the
  archive commit and the gate output; the pull request and merge carry the final
  proof, so this box stays open until the merge.
