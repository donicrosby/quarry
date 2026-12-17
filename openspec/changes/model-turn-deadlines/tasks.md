# Tasks

Build groups 3–8 land in order on one branch, one concern per group: each group
fast-forwards onto the previous group's tip. The recording and the output budget
(groups 5–6) belong to the streaming/usage area and follow group 4, whose dispatch
path and estimate heuristic they use; the two deadlines (group 7) follow the
recording, so an aborted stream leaves its record; the empty-content repair
(group 8) lands after the recording it builds on, its exception and loop catch
together. A build's proof is the whole suites, never the files it touched: all of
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
- [x] 1.2 Amend the change with the empty-content findings: every paid call
  recorded, the explicit output budget, the empty-content repair case (proposal,
  design, tasks, deltas); proof: `validate model-turn-deadlines --strict` prints
  the change is valid with no `✗`, `bash scripts/openspec-validate.sh` prints
  `openspec: OK`, and a scratch-copy archive fold proves the added requirements
  land as intended.

## 2. Verify the spec

- [x] 2.1 Independent review of the spec passes: every requirement verified
  against `src/` and the installed litellm, every scenario's seam named and
  drivable, the retry counts pinned to the pre-change client, the outcome markers
  and the default budget's headroom reconciled with the measured reasoning figures
  in the design, the scratch fold re-proven; proof: the review's recorded outcome
  on the tip it verified.

## 3. Build: the deadline default and the timeout retry policy

- [x] 3.1 Write the failing tests: a role with no override resolves 600 s; every
  deadline default site derives from the shared constant (no independent old-default
  literal remains); a timeout then success at the doubled cap returns in one
  iteration with no burn; two timeouts burn the iteration with corrective feedback
  and exactly two attempts (the fake counted); a persistent 429 keeps the pre-change
  attempt count; the unstructured fallback does not fire on a timeout. Proof: the
  tests fail on the pre-change tree for the stated reasons — the red run reported
  the missing constants, the 120 s defaults, and the timeout retried at the same
  deadline on the unstructured fallback, in
  `tests/unit/test_turn_deadline_defaults.py`,
  `tests/unit/test_litellm_client.py`, `tests/unit/test_agent_loop.py`, and
  `tests/unit/test_panel_config.py`.
- [x] 3.2 Implement the shared constants in `quarry/schemas.py`, derive all sixteen
  default sites and the new idle field's resolution path, and add the client's
  timeout policy (one retry at double the deadline, no fallback on timeout, the
  loop's burn unchanged). Proof: 3.1's tests pass — the four test files green on
  the tip, 47 tests in `test_agent_loop.py` + `test_litellm_client.py`, 5 in
  `test_turn_deadline_defaults.py`, and the panel-default cases.
- [x] 3.3 Whole-suite proof on the group's tip: all of `tests/unit` and
  `tests/golden` (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts
  recorded; `pre-commit run --all-files` passes; the publication scan over the
  group's range is clean.

## 4. Build: streaming aggregation and usage

- [x] 4.1 Write the failing tests: three content chunks aggregate into one
  `ModelResponse` with the concatenated content; reasoning deltas aggregate in
  order; tool-call deltas assemble whole by index; a final usage chunk is recorded
  as-is and unmarked; no usage chunk yields a marked estimate; a zero counter on
  non-empty text falls back to the shared heuristic, still marked; a non-streaming
  provider error keeps the pre-change behavior. Proof: the tests fail on the
  pre-change tree for the stated reasons — `tests/unit/test_litellm_client.py`
  (`test_streamed_*`, `test_missing_usage_chunk_yields_a_marked_estimate`,
  `test_zero_counter_on_non_empty_text_falls_back_to_the_char_heuristic`,
  `test_a_call_time_provider_error_keeps_the_pre_change_fallback`) and the stream
  fakes in `tests/unit/test_agent_loop.py` and `tests/unit/test_retry_backoff.py`
  raise `AttributeError: 'list' object has no attribute 'choices'` and the missing
  `aggregate_stream_chunks` import on the pre-change client.
- [x] 4.2 Implement streamed dispatch (`stream=True`,
  `stream_options={"include_usage": True}`), aggregation via litellm's
  `stream_chunk_builder`, the usage provenance check and marked estimate
  (`usage_estimated` on `ModelInvocation` and `ModelResponse`), with the protocol
  and `MockModelClient` unchanged. Proof: 4.1's tests pass — the three touched
  test files green on the tip (63 passed), and the 21 importer test files green
  (274 passed).
- [x] 4.3 Whole-suite proof on the group's tip: all of `tests/unit` and
  `tests/golden` (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts
  recorded; `pre-commit run --all-files` passes; the publication scan over the
  group's range is clean.

## 5. Build: every paid call is recorded

- [x] 5.1 Write the failing tests: an empty reply with `finish_reason=stop`
  produces an invocation record carrying the usage chunk's tokens and cost and the
  outcome `empty_content`; a streamed call whose aggregated content fails to parse
  records `malformed` with the chunk's usage; a response with `finish_reason=length`
  records `truncated`, not `malformed`; a call-time failure after the retry policy
  records `provider_error` (a marked estimate over partial text when chunks arrived,
  zero counters when nothing arrived); a timeout-retried turn leaves one record per
  attempt; `summarize_model_cost` over a mix of outcomes equals the sum of the
  recorded calls; the loop's running cost counts a parse-failing call and halts
  `budget_exceeded` before re-prompting when the recorded cost reaches the cap.
  Proof: the red run on the pre-change tree failed five client cases — the
  record count was zero (`assert 0 == 1`) and no record carried `outcome` or
  `finish_reason` — and the loop case at import (`EmptyModelContentError`
  absent). The cases are
  `test_empty_content_records_usage_and_cost_before_raising`,
  `test_streamed_parse_failure_records_usage_and_cost`,
  `test_finish_reason_length_marks_invalid_content_as_truncated`,
  `test_timeout_retry_records_each_attempt`,
  `test_call_time_failure_records_partial_text_estimate` in
  `tests/unit/test_litellm_client.py`; the mixed-outcome totals in
  `test_summarize_model_cost_totals_and_breakdown` in
  `tests/unit/test_reporting_activity.py`; and
  `test_parse_failing_call_cost_counts_toward_the_running_total` /
  `test_budget_halts_before_reprompting_a_costly_failed_call` in
  `tests/unit/test_agent_loop.py`.
- [x] 5.2 Implement the record-before-parse order in `complete_structured` with the
  outcome markers (`parsed`, `empty_content`, `malformed`, `truncated`,
  `provider_error`), the `outcome` and `finish_reason` fields on `ModelInvocation`
  (back-compat defaults for pre-change rows), provider-error records with
  partial-text estimates or zero counters, and the loop's record-based running cost
  with the pre-re-prompt budget check. Proof: 5.1's tests pass on this tip —
  `tests/unit/test_litellm_client.py` and `tests/unit/test_reporting_activity.py`
  44 passed; `tests/unit/test_agent_loop.py` 27 passed; `tests/unit/test_hunt_activity.py
  -k budget_exhaustion` 1 passed. The record is built before parsing and
  carries `outcome` and `finish_reason` (with `max_output_tokens` for the later
  budget wiring, defaulting to None); a call-time failure after the retry
  policy records `provider_error` with a marked partial-text estimate or zero
  counters; the loop sums the records each call appended for its running cost
  and checks the cap before a repair re-prompt. ruff check, format --check and
  pyright are clean.
- [x] 5.3 Whole-suite proof on the group's tip: all of `tests/unit` and
  `tests/golden` (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts
  recorded; `pre-commit run --all-files` passes; the publication scan over the
  group's range is clean.

## 6. Build: the explicit output budget

- [x] 6.1 Write the failing tests: a request without an override carries
  `max_tokens` equal to the shared default (8192) and the invocation record carries
  the same budget (a fake `litellm.completion` capturing the params); a per-role
  override replaces the default in the turn deadline's resolution shape; a
  reasoning-heavy turn within the budget returns complete-and-parsed and one above
  it returns truncated-and-marked (`finish_reason=length`, empty or partial
  content) — never unrecorded; the budget rides the unstructured fallback shape
  too. Proof: the red run on the pre-change tree failed for the stated reasons —
  `DEFAULT_MAX_OUTPUT_TOKENS` absent at import (two files),
  `run_agent_loop() got an unexpected keyword argument 'max_output_tokens'`, the
  hunt wrapper handed the loop path no budget, and the panel snapshot round-trip
  dropped it. The cases are `test_shared_default_leaves_reasoning_headroom`,
  `test_panel_models_resolve_the_shared_default`,
  `test_per_role_override_resolves_through_the_shape`,
  `test_panel_entry_derives_the_shared_default`,
  `test_model_request_carries_the_shared_default` and
  `test_every_default_site_derives_from_the_shared_constant` in
  `tests/unit/test_output_budget.py`; the three role-config cases in
  `tests/unit/test_panel_config.py`; `test_max_output_tokens_reaches_model_request`
  / `test_max_output_tokens_defaults_to_8192` in `tests/unit/test_agent_loop.py`;
  `test_request_without_an_override_carries_the_default_output_budget`,
  `test_per_role_output_budget_override_reaches_the_wire_and_the_record`,
  `test_output_budget_rides_the_unstructured_fallback_shape`,
  `test_reasoning_within_the_budget_returns_parsed`,
  `test_reasoning_that_exhausts_the_budget_returns_truncated_and_marked` and
  `test_a_provider_error_record_carries_the_output_budget` in
  `tests/unit/test_litellm_client.py`;
  `test_hunt_activity_passes_the_resolved_output_budget` in
  `tests/unit/test_hunt_activity.py`; and
  `test_panel_json_for_role_preserves_output_budget` in
  `tests/integration/test_panel_plumbing.py`.
- [x] 6.2 Implement `DEFAULT_MAX_OUTPUT_TOKENS` in `quarry/schemas.py`, derive the
  `max_output_tokens` setting at every default site in the turn deadline's
  resolution shape (`ModelTier` / `RoleConfig` / `ModelPanelEntry`, the activity
  inputs and pass-through, `run_agent_loop`, `ModelRequest`), set litellm's
  `max_tokens` from it on both shapes, and record the budget on the invocation
  record. Proof: 6.1's tests pass — the seven budget-resolution cases
  (including the snapshot resolver's override, red on the pre-change resolver
  because the round-trip resolved the default instead of the frozen 2048) and
  the three role-config cases green, the two loop spies on the resolved value,
  the six client cases (wire, override, fallback shape, parsed-within,
  truncated-above, provider-error record), the hunt wrapper's pass-through and
  the panel snapshot round-trip all green; the touched files plus the direct
  importers ran 181 passed (the replay resolver and runner files among them),
  and the panel snapshot round-trip file 13 passed on the implementation tip.
- [x] 6.3 Whole-suite proof on the group's tip: all of `tests/unit` and
  `tests/golden` (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts
  recorded; `pre-commit run --all-files` passes; the publication scan over the
  group's range is clean.

## 7. Build: the two deadlines and the abort

- [x] 7.1 Write the failing tests: a stream completing within both deadlines
  returns normally and closes; a mid-stream silence past the idle deadline aborts,
  closes (the fake's close recorded) and fails as a timeout; a stream still
  producing at the total deadline aborts, closes and fails as a timeout; before the
  first chunk only the total deadline bounds the wait; a deadline failure retries
  once at the doubled total then burns the iteration. Proof: the red run on the
  pre-change tree failed for the stated reasons — the stalled and the producing
  streams never timed out, so the client drained them to a `ValueError`
  ("streamed completion yielded no chunks") instead of failing as a timeout, and
  the loop test burned three iterations with no doubled retry (all attempts at the
  base 600 s). The cases are
  `test_a_stream_finishing_inside_both_deadlines_returns_and_closes`,
  `test_idle_silence_aborts_the_stream_and_closes_it`,
  `test_a_producing_stream_aborts_at_the_total_deadline`,
  `test_time_to_first_chunk_is_bounded_by_the_total_deadline_only` and
  `test_the_retry_attempt_keeps_the_idle_deadline` in
  `tests/unit/test_litellm_client.py`, and
  `test_an_idle_deadline_burns_the_iteration_after_the_doubled_retry` in
  `tests/unit/test_agent_loop.py`.
- [x] 7.2 Implement the reader-thread/queue deadline watcher (idle between chunks
  after the first, total over the attempt), abort-and-close on either deadline, and
  the timeout raising that enters the retry policy; the retry attempt doubles the
  total and keeps the idle. Proof: 7.1's tests pass — the six client cases and the
  loop case green (`tests/unit/test_litellm_client.py` and
  `tests/unit/test_agent_loop.py`: 75 passed, serial), the stalled stream resetting
  the idle deadline on its first chunk and aborting 1 s later, the producing stream
  aborting at the total while chunks kept arriving, time-to-first-token untouched
  by the idle deadline, and both deadline paths taking exactly two attempts at the
  base and doubled totals before the turn burns. `ruff check`, `ruff format
  --check` and `pyright` are clean on the tip.
- [x] 7.3 Whole-suite proof on the group's tip: all of `tests/unit` and
  `tests/golden` (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts
  recorded; `pre-commit run --all-files` passes; the publication scan over the
  group's range is clean.

## 8. Build: the empty-content repair case

- [x] 8.1 Write the failing tests: an empty first answer followed by a valid one —
  exactly one repair re-prompt, no iteration advance, the feedback rendered from the
  empty-content template naming the empty reply; persistent empty content — exactly
  `max_parse_retries` re-prompts then `schema_rejected` (the bound unchanged); an
  empty reply with `finish_reason=length` — the record's outcome is `truncated` and
  the feedback still names the empty reply; non-empty malformed output keeps the
  generic schema-repair feedback. Proof: the red run on the pre-change tree failed
  for the stated reasons — the empty-content template did not exist (the registry
  raised `TemplateNotFoundError` while the loop answered an empty reply with the
  generic schema-repair text and a `retry 1/2` … `retry 3/2` label), and the client
  raised the parse `ValidationError` (`Invalid JSON: EOF while parsing a value at
  line 1 column 0`, `input_value=''`) for empty content instead of the empty-content
  class, with a null content raising `ValueError: LiteLLM completion returned no
  text content` before any record was written. The cases are
  `test_an_empty_first_answer_repairs_once_with_the_empty_content_feedback`,
  `test_persistent_empty_content_keeps_the_parse_retry_bound`,
  `test_a_truncated_empty_reply_still_gets_the_empty_reply_feedback`,
  `test_non_empty_malformed_output_keeps_the_generic_schema_repair_feedback` and
  `test_the_repair_warning_labels_attempts_within_the_bound` in
  `tests/unit/test_agent_loop.py`, and
  `test_empty_content_records_usage_and_cost_before_raising`,
  `test_whitespace_only_content_raises_empty_content_after_recording`,
  `test_null_content_raises_empty_content_after_recording` and
  `test_an_empty_reply_cut_at_the_budget_is_truncated_and_empty` in
  `tests/unit/test_litellm_client.py`.
- [x] 8.2 Implement `EmptyModelContentError` in `quarry_models/types.py`, the
  client raising it after recording when the content is `None`, empty or
  whitespace-only, the loop's `(ValidationError, EmptyModelContentError)` catch in
  the bounded parse-retry branch, and the `_feedback/empty_content.1.0.0.j2`
  template with its renderer branch. Proof: 8.1's tests pass — the client writes the
  invocation record first and then raises `EmptyModelContentError` for empty,
  whitespace-only and null content (`_content` returns an empty string for a null
  message content instead of failing before the record), an empty reply cut at the
  output budget records `truncated` and raises the empty class, and the loop renders
  the empty-content template on the re-prompt while non-empty malformed output keeps
  the schema-repair template; the four loop cases and four client cases are green in
  `tests/unit/test_agent_loop.py` and `tests/unit/test_litellm_client.py`.
  `ruff check`, `ruff format --check` and `pyright` are clean on the tip.
- [x] 8.3 Fix the repair warning's attempt label: the counter increments before the
  log today, so the exhausting failure prints `max+1/max`. Make the warning label the
  attempt `n/max_parse_retries` with `n` starting at 1 and never exceeding
  `max_parse_retries` (a one-line fix to the increment/log order or the logged count).
  Proof (red-first): a test capturing the warning on persistent empty content asserts
  the first repair reads `1/max` and no warning reads above `max/max`; it failed on
  the current label (three warnings, `retry 1/2`, `retry 2/2`, `retry 3/2`) and
  passes after the fix — `test_the_repair_warning_labels_attempts_within_the_bound`
  captures exactly two warnings, `empty-content repair (attempt 1/2)` and
  `(attempt 2/2)`, because the exhaustion check now runs before the increment and
  log (the halt still lands on the same failure, so the re-prompt count is
  unchanged). 8.1's tests stay green.
- [x] 8.4 Whole-suite proof on the group's tip: all of `tests/unit` and
  `tests/golden` (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts
  recorded; `pre-commit run --all-files` passes; the publication scan over the
  group's range is clean.

## 9. Independent reviews

- [x] 9.1 Independent review of the deadline default and retry policy passes: the
  whole suites re-run independently on the group's tip, counts recorded, and
  `tasks.md` checked against the diff both ways.
- [x] 9.2 Independent review of streaming aggregation and usage passes: the whole
  suites re-run independently on the group's tip, counts recorded, and `tasks.md`
  checked against the diff both ways.
- [x] 9.3 Independent review of the every-paid-call recording passes: the whole
  suites re-run independently on the group's tip, counts recorded, and `tasks.md`
  checked against the diff both ways.
- [x] 9.4 Independent review of the explicit output budget passes: the whole suites
  re-run independently on the group's tip, counts recorded, and `tasks.md` checked
  against the diff both ways.
- [x] 9.5 Independent review of the two deadlines passes: the whole suites re-run
  independently on the group's tip, counts recorded, and `tasks.md` checked against
  the diff both ways.
- [x] 9.6 Independent review of the empty-content repair case passes: the whole
  suites re-run independently on the group's tip, counts recorded, and `tasks.md`
  checked against the diff both ways.

## 10. Land and archive

- [ ] 10.1 Archive through the CLI on the landing branch:
  `validate model-turn-deadlines --strict`, then `archive model-turn-deadlines --yes`
  (clock pinned to UTC), the store gate prints `openspec: OK` after the archive, and
  the `AGENTS.md` model-layer row named in the proposal is applied. Proof: the
  archive commit and the gate output; the pull request and merge carry the final
  proof, so this box stays open until the merge.