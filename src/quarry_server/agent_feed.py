from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, cast

from quarry.schemas import AgentFeedRow, WorkflowEvent
from quarry_models.agent_log import AgentLogEvent

STRING_LIMIT = 8000
INPUT_LIST_LIMIT = 50
INPUT_PREVIEW_LIMIT = 500
TRUNCATION_MARKER = "…[truncated]"


@dataclass(frozen=True)
class AgentFeedProjection:
    rows: list[AgentFeedRow]
    record_count: int
    skipped: int
    next_seq: int
    skipped_sequences: list[int]
    iteration_count: int


def event_matches_instance(payload: dict[str, Any], instance_id: str) -> bool:
    """Whether an action event may attach to the log written for ``instance_id``.

    An event stamped with a different instance never attaches. Events stored before
    the payload carried an instance id keep the legacy role + iteration match.
    """
    stored_instance = payload.get("instance_id")
    return stored_instance is None or stored_instance == instance_id


def project_agent_log(
    content: bytes,
    *,
    role: str,
    instance_id: str | None = None,
    action_events: list[WorkflowEvent],
) -> AgentFeedProjection:
    """Project complete JSONL records into bounded, ordered display rows."""
    matched_by_iteration: dict[str, str] = {}
    fallback_by_iteration: dict[str, str] = {}
    for event in action_events:
        if event.event_type != "agent.action_proposed":
            continue
        payload = event.payload
        if payload.get("agent_kind") != role:
            continue
        if instance_id is not None and not event_matches_instance(payload, instance_id):
            continue
        iteration = payload.get("iteration")
        summary = payload.get("reasoning_summary")
        if not isinstance(iteration, str) or not isinstance(summary, str):
            continue
        if payload.get("instance_id") is None:
            fallback_by_iteration[iteration] = summary
        else:
            matched_by_iteration[iteration] = summary
    # An event naming the log's own instance beats an older-shape event for the
    # same iteration; the role + iteration fallback fills only what no instance
    # match covers, so a scan logged before the instance id still renders.
    events_by_iteration: dict[str, str] = {
        **fallback_by_iteration,
        **matched_by_iteration,
    }

    records: list[tuple[int, AgentLogEvent]] = []
    skipped = 0
    skipped_sequences: list[int] = []
    next_seq = 0
    for seq, raw_line in enumerate(content.splitlines(keepends=True), start=1):
        if not raw_line.endswith(b"\n"):
            break
        next_seq = seq
        try:
            decoded = raw_line.decode("utf-8").strip()
            record = AgentLogEvent.model_validate_json(decoded)
        except (UnicodeDecodeError, ValueError):
            skipped += 1
            skipped_sequences.append(seq)
            continue
        records.append((seq, record))

    rows: list[AgentFeedRow] = []
    rows_by_call_id: dict[str, int] = {}
    legacy_calls: dict[int, list[int]] = defaultdict(list)
    attached_iterations: set[str] = set()
    for seq, record in records:
        if record.event == "model_call":
            if record.reasoning_text:
                rows.append(
                    AgentFeedRow(
                        seq=seq,
                        kind="reasoning",
                        reasoning_text=_bounded_text(record.reasoning_text),
                    )
                )
        elif record.event == "tool_call":
            iteration = str(record.iteration)
            reasoning_summary = (
                events_by_iteration.get(iteration) if iteration not in attached_iterations else None
            )
            attached_iterations.add(iteration)
            row = AgentFeedRow(
                seq=seq,
                kind="tool_call",
                tool_name=_bounded_text(record.tool_name or ""),
                inputs_preview=_inputs_preview(record.inputs or {}),
                status="running",
                reasoning_summary=(
                    _bounded_text(reasoning_summary) if reasoning_summary is not None else None
                ),
            )
            rows.append(row)
            row_index = len(rows) - 1
            if record.tool_call_id:
                rows_by_call_id[record.tool_call_id] = row_index
            else:
                legacy_calls[record.iteration].append(row_index)
        elif record.event == "tool_result":
            row_index: int | None = None
            if record.tool_call_id:
                row_index = rows_by_call_id.get(record.tool_call_id)
            else:
                pending = legacy_calls.get(record.iteration)
                if pending:
                    row_index = pending.pop(0)
            if row_index is not None:
                rows[row_index] = rows[row_index].model_copy(
                    update={
                        "updated_seq": seq,
                        "output": _bounded_text(record.output or ""),
                        "status": "ok" if record.ok is not False else "failed",
                    }
                )
        elif record.event == "stop":
            rows.append(
                AgentFeedRow(
                    seq=seq,
                    kind="stop",
                    stop_reason=_bounded_text(record.stop_reason or ""),
                )
            )

    rows.sort(key=row_sequence)
    return AgentFeedProjection(
        rows=rows,
        record_count=len(records),
        skipped=skipped,
        next_seq=next_seq,
        skipped_sequences=skipped_sequences,
        iteration_count=max((record.iteration for _, record in records), default=0),
    )


def row_sequence(row: AgentFeedRow) -> int:
    """The log line that most recently changed a projected row."""
    return row.updated_seq if row.updated_seq is not None else row.seq


def _bounded_text(value: str) -> str:
    if len(value) <= STRING_LIMIT:
        return value
    return value[:STRING_LIMIT] + TRUNCATION_MARKER


def _inputs_preview(inputs: dict[str, Any]) -> str:
    bounded = _bound_value(inputs)
    encoded = json.dumps(bounded, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(encoded) <= INPUT_PREVIEW_LIMIT:
        return encoded
    marker = TRUNCATION_MARKER
    return encoded[: INPUT_PREVIEW_LIMIT - len(marker)] + marker


def _bound_value(value: object) -> object:
    if isinstance(value, str):
        return _bounded_text(value)
    if isinstance(value, dict):
        mapping = cast("dict[object, object]", value)
        return {str(key): _bound_value(item) for key, item in mapping.items()}
    if isinstance(value, list):
        items = cast("list[object]", value)
        bounded_items = [_bound_value(item) for item in items[:INPUT_LIST_LIMIT]]
        omitted = len(items) - INPUT_LIST_LIMIT
        if omitted > 0:
            bounded_items.append(f"…[{omitted} items omitted]")
        return bounded_items
    return value
