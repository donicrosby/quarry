## 1. Accept `agent_instance_id` and artifact store in the loop

- [x] 1.1 Add `agent_instance_id: str | None`, `agent_log_store: ArtifactStore | None`, and `replay_mode: bool = False` parameters to `run_agent_loop` in `src/quarry_models/loop.py:218`. — reconciled: loop.py:398 signature has agent_instance_id, agent_log_store, replay_mode
- [x] 1.2 When both are `None`, skip all log writes (backward compatible — existing callers unchanged). — reconciled: _emit_log no-ops unless both id and store; tests test_no_instance_id/no_store_writes_nothing

## 2. Implement JSONL append logic

- [x] 2.0 Define `AgentLogEvent`, a frozen Pydantic BaseModel entry schema in `quarry_models` (fields per the Log entry schema requirement). — reconciled: quarry_models/agent_log.py AgentLogEvent frozen BaseModel, envelope + event fields
- [x] 2.1 Define a private `_append_log_line(store, key, entry)` helper that serialises an `AgentLogEvent` as one JSON line and appends it to `agents/<scan_id>/<role>/<instance_id>.jsonl` via `store.append_bytes(key, data, kind=ArtifactKind.AGENT_LOG, content_type="application/x-ndjson")`. — reconciled: loop.py:311 _append_log_line -> append_bytes(kind=AGENT_LOG, application/x-ndjson)
- [x] 2.2 On each tool dispatch, emit a `tool_call` line with `tool_name` and redacted `inputs` (run inputs through `scrub()` before writing). — reconciled: loop.py:934 _emit_log("tool_call", tool_name=..., inputs=_redact_inputs(...))
- [x] 2.3 On each tool result, emit a `tool_result` line with scrubbed `output` text. — reconciled: loop.py:983 _emit_log("tool_result", output=scrub(output_text).text)
- [x] 2.4 On each model call (after `client.complete_structured` returns), emit a `model_call` line with `model_invocation_id` (from the client's recorded invocations — the most recent entry). — reconciled: loop.py:711 model_call with last_model_invocation_id(client), most recent entry
- [x] 2.5 On loop termination, emit a `stop` line with `stop_reason`, `iterations_used`, `total_cost`. — reconciled: loop.py _finish emits stop with stop_reason, iterations_used, total_cost
- [x] 2.6 Each line carries `instance_id`, `timestamp` (ISO 8601 UTC), `event`, `iteration`, and `replay` (false unless `replay_mode`). — reconciled: AgentLogEvent has instance_id, timestamp=now(UTC), event, iteration, replay
- [x] 2.7 Add `ArtifactKind.AGENT_LOG = "agent_log"` to the `ArtifactKind` enum in `src/quarry/schemas.py`. — reconciled: schemas.py:226 ArtifactKind.AGENT_LOG = "agent_log"

## 3. Deterministic instance ID computation

- [x] 3.1 Define `compute_agent_instance_id(role, task_id) -> str` in `quarry_models.loop` (or a new `quarry_models.agent_log` module). The ID SHALL be `<role>-<task_id_prefix_8>` (first 8 chars of the task UUID); `scan_id` scopes the artifact path only. — reconciled: agent_log.py compute_agent_instance_id returns f"{role}-{task_id[:8]}"
- [x] 3.2 Callers pass this computed ID into `run_agent_loop` as `agent_instance_id`. — reconciled: 12 activities pass computed id as agent_instance_id (hunt.py:356, validate.py:554)

## 4. Wire into activity callers

- [x] 4.1 In each activity that builds an `event_sink` via `make_event_sink` (hunt, validate, gapfill, recon, prove, trace, dynamic-validate, exploit, live-recon, dedup, calibrate, kb-recon — all 12 `run_agent_loop` callers; `quarry_benchmark/agent.py` is excluded): compute `agent_instance_id` from the role string and `task.id`, then pass it and the artifact store to `run_agent_loop`. — reconciled: all 12 run_agent_loop callers wired; benchmark/agent.py excluded per spec
- [x] 4.2 For activities that already pass `artifact_store_path` to the loop (all of them after ADR-020 Phase 7a), resolve or build the `ArtifactStore` from the path and pass it as `agent_log_store`. — reconciled: 12 activities build LocalArtifactStore(artifact_root) as agent_log_store (hunt.py:357)

## 5. Replay safety

- [x] 5.1 In `src/quarry_replay/runner.py`, compute the same `agent_instance_id` from the resolved replay inputs and pass `replay_mode=True`, so replay appends to the original log file with `replay: true` lines. — reconciled: runner.py passes replay_mode=True; activities derive same id from resolver-overlaid persisted ids
- [x] 5.2 Verify: replay run appends lines after the original run's lines (no truncation). — reconciled: test_replay_appends_to_the_original_persisted_hunt_log passed

## 6. Tests

- [x] 6.1 Unit test: `run_agent_loop` with `agent_instance_id` + mock store writes expected JSONL lines. — reconciled: test_loop_writes_jsonl_lines passed (test_agent_log.py: 14 passed)
- [x] 6.2 Unit test: loop without `agent_instance_id` writes nothing (backward compatible). — reconciled: test_no_instance_id_writes_nothing and test_no_store_writes_nothing passed
- [x] 6.3 Unit test: deterministic instance ID — same `(scan_id, role, task_id)` yields same ID. — reconciled: test_instance_id_is_deterministic passed -> hunt-abc12345
- [x] 6.4 Unit test: replay appends — run twice with same instance ID, verify both runs' lines present. — reconciled: test_replay_appends_without_truncating passed (5 original + 5 replay lines)
- [x] 6.5 Unit test: tool call args are redacted, tool results are scrubbed in log lines. — reconciled: test_tool_call_args_and_result_are_scrubbed passed (redacted args/result)

## 7. Gates

- [x] 7.1 `uv run ruff check .` clean. — reconciled: uv run ruff check . -> All checks passed!
- [x] 7.2 `uv run ruff format --check .` clean. — reconciled: uv run ruff format --check . -> 548 files already formatted
- [x] 7.3 `uv run pyright` strict clean. — reconciled: uv run pyright -> 0 errors, 0 warnings, 0 informations
- [x] 7.4 `uv run pytest tests/unit -q -n 4` passes with new tests. — reconciled: uv run pytest tests/unit -q -n 4 -> 2975 passed, 8 skipped
- [x] 7.5 `openspec validate per-agent-durable-logs --strict` clean. — reconciled: openspec validate per-agent-durable-logs --strict -> change is valid