from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, cast

from quarry.schemas import WorkflowEvent
from quarry_models.agent_log import AgentLogEvent
from quarry_server.agent_feed import project_agent_log

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _log_line(event: str, iteration: int = 1, **fields: object) -> bytes:
    typed_fields = cast("dict[str, Any]", fields)
    return (
        AgentLogEvent(
            instance_id="hunt-task-1",
            timestamp=NOW,
            event=event,  # type: ignore[arg-type]
            iteration=iteration,
            **typed_fields,
        )
        .model_dump_json(exclude_none=True)
        .encode()
        + b"\n"
    )


def _action_event(iteration: str, summary: str) -> WorkflowEvent:
    return WorkflowEvent(
        id=f"event-{iteration}",
        scan_id="scan-1",
        workspace_id="local",
        event_type="agent.action_proposed",
        payload={
            "agent_kind": "hunt",
            "iteration": iteration,
            "reasoning_summary": summary,
        },
        created_at=NOW,
    )


def test_projection_pairs_calls_and_attaches_action_reasoning() -> None:
    content = b"".join(
        [
            _log_line(
                "tool_call",
                tool_name="read_file",
                inputs={"path": "a.py"},
                tool_call_id="c1",
            ),
            _log_line("tool_result", output="file contents", tool_call_id="c1", ok=True),
            _log_line("model_call", iteration=2, reasoning_text="Need to inspect another path"),
            _log_line("tool_call", iteration=2, tool_name="grep", inputs={}, tool_call_id="c2"),
            _log_line("stop", iteration=2, stop_reason="final_answer", iterations_used=2),
        ]
    )

    projection = project_agent_log(
        content,
        role="hunt",
        action_events=[
            _action_event("1", "Check the source"),
            _action_event("2", "Find a call site"),
        ],
    )

    assert projection.record_count == 5
    assert projection.skipped == 0
    assert [row.kind for row in projection.rows] == ["tool_call", "reasoning", "tool_call", "stop"]
    first, reasoning, second, stop = projection.rows
    assert first.seq == 1
    assert first.status == "ok"
    assert first.output == "file contents"
    assert first.reasoning_summary == "Check the source"
    assert reasoning.seq == 3
    assert reasoning.reasoning_text == "Need to inspect another path"
    assert second.seq == 4
    assert second.status == "running"
    assert second.reasoning_summary == "Find a call site"
    assert stop.seq == 5
    assert stop.stop_reason == "final_answer"


def test_projection_keeps_old_logs_and_pairs_legacy_records_by_order() -> None:
    content = b"".join(
        [
            _log_line("tool_call", tool_name="list_dir", inputs={"path": "."}),
            _log_line("tool_result", output="src/"),
        ]
    )

    projection = project_agent_log(content, role="hunt", action_events=[])

    assert len(projection.rows) == 1
    row = projection.rows[0]
    assert row.seq == 1
    assert row.status == "ok"
    assert row.output == "src/"
    assert row.reasoning_summary is None


def test_projection_bounds_strings_and_list_values_with_count_markers() -> None:
    large_output = "x" * 9000
    inputs = {"numbers": list(range(51))}
    content = _log_line(
        "tool_call",
        tool_name="inspect",
        inputs=inputs,
        tool_call_id="c1",
    ) + _log_line("tool_result", output=large_output, tool_call_id="c1", ok=True)

    projection = project_agent_log(content, role="hunt", action_events=[])
    row = projection.rows[0]
    assert row.inputs_preview is not None
    parsed_inputs = json.loads(row.inputs_preview)

    assert row.output is not None and row.output.endswith("…[truncated]")
    assert len(row.output) == 8000 + len("…[truncated]")
    assert parsed_inputs["numbers"][-1] == "…[1 items omitted]"
    assert len(row.inputs_preview) <= 500


def test_projection_skips_and_counts_invalid_or_unknown_log_lines() -> None:
    content = (
        b"not json\n[]\n{"
        + b'"event":"unknown"}'
        + b"\n"
        + _log_line("stop", stop_reason="final_answer", iterations_used=1)
    )

    projection = project_agent_log(content, role="hunt", action_events=[])

    assert projection.skipped == 3
    assert projection.record_count == 1
    assert [row.seq for row in projection.rows] == [4]


def test_projection_caps_strings_and_counts_long_lists() -> None:
    content = b"".join(
        [
            _log_line("tool_call", tool_name="x" * 9000, inputs={}),
            _log_line(
                "tool_call",
                tool_name="inspect",
                inputs={"values": ["x" for _ in range(51)]},
            ),
        ]
    )

    projection = project_agent_log(content, role="hunt", action_events=[])

    assert projection.rows[0].tool_name is not None
    assert len(projection.rows[0].tool_name) == 8000 + len("…[truncated]")
    assert projection.rows[0].tool_name.endswith("…[truncated]")
    assert projection.rows[1].inputs_preview is not None
    value_list = json.loads(projection.rows[1].inputs_preview)["values"]
    assert len(value_list) == 51
    assert value_list[-1] == "…[1 items omitted]"


def test_projection_uses_tool_result_line_as_update_sequence() -> None:
    content = b"".join(
        [
            _log_line("tool_call", tool_name="read_file", inputs={}, tool_call_id="c1"),
            _log_line("model_call", iteration=2),
            _log_line("tool_result", tool_call_id="c1", output="done", ok=True),
        ]
    )

    projection = project_agent_log(content, role="hunt", action_events=[])
    updated_row = projection.rows[0]

    assert updated_row.seq == 1
    assert updated_row.updated_seq == 3
    assert updated_row.status == "ok"
    assert projection.next_seq == 3


def test_projection_ignores_an_incomplete_trailing_line() -> None:
    complete = _log_line("stop", stop_reason="final_answer", iterations_used=1)
    projection = project_agent_log(complete + b'{"event":"stop"', role="hunt", action_events=[])

    assert projection.record_count == 1
    assert projection.next_seq == 1
    assert projection.skipped == 0
