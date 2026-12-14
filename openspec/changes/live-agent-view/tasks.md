# Tasks

## 1. Author

- [x] 1.1 Author the proposal, design, tasks and deltas against the tree: every design point decided with its reason, every cited existing symbol verified in `src/` or `tests/`, the orphaned panel's fate decided — proof: the files in this change directory and the verified-symbol record in the design's Context

## 2. Verify the spec

- [x] 2.1 Validate this change with the pinned CLI (the `VERSION` line of `scripts/openspec-validate.sh`): `validate live-agent-view --strict` reports the change valid with no `✗` and no `would refuse` — proof: the validator's output line for this change
- [x] 2.2 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [x] 2.3 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once in the folded specs and nothing else changed — proof: the recorded scratch-fold output

## 3. Build: capture

- [x] 3.1 Red first: a loop test whose mock client returns reasoning finds the `reasoning_text` record — it fails before this build — proof: the recorded failing run
- [x] 3.2 `ModelResponse` gains the optional reasoning text; the LiteLLM client fills it from the response's reasoning channel (nothing else in that file changes); `MockModelClient` can return one — proof: unit tests (a returned reasoning fills the field; none leaves it absent)
- [x] 3.3 The loop writes the reasoning on the `model_call` record scrubbed and cut to the cap with the truncation marker, stamps the same `tool_call_id` on each call and its result and the `ok` flag on the result, and omits absent fields so old-format lines still parse — proof: `tests/unit/test_agent_log.py` extended (secret-looking reasoning scrubbed, over-cap stored as `text[:cap] + marker`, no reasoning byte-identical, shared id, outcome flag, old-format parse)
- [x] 3.4 Whole suites green on the branch: all of `tests/unit` and `tests/golden`, then all of `tests/integration` serially — proof: the recorded counts

## 4. Build: feed

- [x] 4.1 Red first: an API test against a synthetic agent log (records written to the scan's agents directory) — the routes do not exist before this build — proof: the recorded failing run
- [x] 4.2 The row models in `src/quarry/schemas.py` and the pure projection module: pairing by `tool_call_id` with order fallback, action reasoning attached by the event's role and instance (role + iteration fallback for events stored before the instance id), bounded strings with the marker, unparseable lines skipped and counted — proof: projection unit tests (one row per call with status, old log renders, over-bound truncated, unparseable skipped and counted, action reasoning attaches from events stored the way the loop stores them — string iteration — and is empty without events)
- [x] 4.3 The feed router mounted in `src/quarry_server/app.py`: the agents list, the per-agent page (`after_seq`, `next_seq`, `limit`, `skipped`), and the SSE tail with `id:` frames and `Last-Event-ID` resume, reading the artifact root from the scan's persisted `output_dir` metadata — proof: API tests (two cursor pages no gap no duplicate, reconnect resumes exactly, appended lines served, finished scan replays then closes, stop closes the stream, unknown agent 404, over-limit refused, action reasoning attaches from events stored the way the loop stores them and is empty without events)
- [x] 4.4 `QuarryClient` gains the agents list, the page, and the stream iterator that yields rows and remembers the last seq — proof: client tests with a fake transport
- [x] 4.5 Whole suites green on the branch: all of `tests/unit` and `tests/golden`, then all of `tests/integration` serially — proof: the recorded counts

## 5. Build: view

- [x] 5.1 Write one Textual pilot test in the first ten minutes and record what the framework emits under warnings-are-errors; an unavoidable framework warning is a finding against this spec (a targeted filter with category and module is the only permitted form, never a blanket ignore) — proof: the recorded pilot run output
- [x] 5.2 Red first: a pilot test with a fake client renders the rows of a synthetic log — the screen is not mounted before this build — proof: the recorded failing run
- [x] 5.3 `LiveAgentScreen`: header (scan id, stage, round label), agent list, transcript (reasoning dim, action hypothesis, status glyphs, bounded output, expand), the transcript row bound, follow-tail and finished-replay; the orphaned `WorkerActivityPanel` removed with `format_round_label` and its round-counter tests migrated — proof: pilot tests (render, follow, replay, bound, expand) and the migrated round-counter tests passing in their new home
- [ ] 5.4 `Dashboard.ScanSelected` carries the status: terminal scans open findings, others the live view; escape returns to the dashboard and the findings binding opens findings; the screen uses the stream and falls back to polling the page from the remembered seq when it drops — proof: pilot tests (navigation both ways, the bindings, the drop fallback with no gap and no duplicate)
- [ ] 5.5 Whole suites green on the branch: all of `tests/unit` and `tests/golden`, then all of `tests/integration` serially — proof: the recorded counts

## 6. Review

- [ ] 6.1 Independent review of the capture passes
- [ ] 6.2 Independent review of the feed passes
- [ ] 6.3 Independent review of the view passes

## 7. Archive

- [ ] 7.1 Close through the pinned CLI: `validate live-agent-view --strict`, then `archive live-agent-view --yes`; `bash scripts/openspec-validate.sh` prints `openspec: OK` on the archived tree — proof: the archive's own output line and the gate's output
