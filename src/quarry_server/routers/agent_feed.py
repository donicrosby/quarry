from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Query, Request
from sse_starlette.sse import EventSourceResponse

from quarry.config import QuarrySettings
from quarry.schemas import (
    AgentFeedAgent,
    AgentFeedPage,
    AgentFeedRow,
    Scan,
    ScanStatus,
    WorkflowEvent,
)
from quarry_artifacts.local import LocalArtifactStore
from quarry_persistence import QuarryRepository
from quarry_server.agent_feed import (
    AgentFeedProjection,
    event_matches_instance,
    project_agent_log,
    row_sequence,
)

router = APIRouter(prefix="/scans", tags=["agent-feed"])
_TERMINAL_SCAN_STATUSES = {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}
_PAGE_LIMIT = 1000
_POLL_INTERVAL_SECONDS = 1


@router.get("/{scan_id}/agents")
async def list_scan_agents(scan_id: str, request: Request) -> list[AgentFeedAgent]:
    repository = _repository(request)
    scan = _load_scan(repository, scan_id)
    store = _artifact_store(scan)
    directory = _agent_directory(store, scan_id)
    if not directory.exists():
        return []

    agents: list[AgentFeedAgent] = []
    for path in sorted(directory.glob("*/*.jsonl")):
        relative_key = path.relative_to(store.root).as_posix()
        content = store.get_text(relative_key)
        if content is None:
            continue
        role = path.parent.name
        instance_id = path.stem
        projection = project_agent_log(
            content.encode("utf-8"), role=role, instance_id=instance_id, action_events=[]
        )
        stop = next((row for row in reversed(projection.rows) if row.kind == "stop"), None)
        state: Literal["running", "finished", "stopped"] = "running"
        if stop is not None:
            state = "finished" if stop.stop_reason == "final_answer" else "stopped"
        agents.append(
            AgentFeedAgent(
                role=role,
                instance_id=instance_id,
                record_count=projection.record_count,
                state=state,
                iteration_count=projection.iteration_count,
            )
        )
    return agents


@router.get("/{scan_id}/agents/{role}/{instance_id}/events", response_model=None)
async def get_agent_feed(
    scan_id: str,
    role: str,
    instance_id: str,
    request: Request,
    after_seq: int = Query(default=0, ge=0),
    limit: int = Query(default=200, ge=1, le=_PAGE_LIMIT),
) -> AgentFeedPage | EventSourceResponse:
    repository = _repository(request)
    scan = _load_scan(repository, scan_id)
    log_content = _load_agent_log(scan, role, instance_id)
    action_events = _load_action_events(repository, scan_id, instance_id)
    projection = project_agent_log(
        log_content.encode("utf-8"),
        role=role,
        instance_id=instance_id,
        action_events=action_events,
    )

    if "text/event-stream" in request.headers.get("accept", ""):
        cursor = after_seq
        last_event_id = request.headers.get("last-event-id")
        if last_event_id is not None:
            try:
                cursor = max(0, int(last_event_id))
            except ValueError:
                raise HTTPException(
                    status_code=400,
                    detail="Last-Event-ID must be an integer",
                ) from None
        return EventSourceResponse(
            _agent_stream(
                request=request,
                scan=scan,
                role=role,
                instance_id=instance_id,
                repository=repository,
                action_events=action_events,
                after_seq=cursor,
                initial_content=log_content,
                initial_projection=projection,
            ),
            ping=15,
        )

    available = _changed_rows(projection, after_seq)
    page_rows = available[:limit]
    if len(available) > limit and page_rows:
        next_seq = row_sequence(page_rows[-1])
    else:
        next_seq = max(after_seq, projection.next_seq)
    return AgentFeedPage(
        rows=page_rows,
        next_seq=next_seq,
        skipped=sum(1 for seq in projection.skipped_sequences if after_seq < seq <= next_seq),
    )


def _changed_rows(projection: AgentFeedProjection, after_seq: int) -> list[AgentFeedRow]:
    return sorted(
        (row for row in projection.rows if row_sequence(row) > after_seq),
        key=lambda row: (row_sequence(row), row.seq),
    )


async def _agent_stream(
    *,
    request: Request,
    scan: Scan,
    role: str,
    instance_id: str,
    repository: QuarryRepository,
    action_events: list[WorkflowEvent],
    after_seq: int,
    initial_content: str,
    initial_projection: AgentFeedProjection,
) -> AsyncIterator[dict[str, str]]:
    cursor = after_seq
    last_size = len(initial_content.encode("utf-8"))
    projection = initial_projection
    while True:
        if await request.is_disconnected():
            return
        for row in _changed_rows(projection, cursor):
            seq = row_sequence(row)
            yield {"id": str(seq), "data": row.model_dump_json()}
            cursor = seq
            if row.kind == "stop":
                return
        if any(row.kind == "stop" and row_sequence(row) <= cursor for row in projection.rows):
            return

        current_scan = _load_scan(repository, scan.id)
        try:
            latest_content = _read_agent_log(current_scan, role, instance_id)
        except FileNotFoundError:
            return
        latest_size = len(latest_content.encode("utf-8"))
        if latest_size < last_size:
            return
        if latest_size > last_size:
            last_size = latest_size
            action_events = _load_action_events(repository, scan.id, instance_id) or action_events
            projection = project_agent_log(
                latest_content.encode("utf-8"),
                role=role,
                instance_id=instance_id,
                action_events=action_events,
            )
            continue
        if current_scan.status in _TERMINAL_SCAN_STATUSES:
            return
        await _wait_for_poll()


async def _wait_for_poll() -> None:
    await asyncio.sleep(_POLL_INTERVAL_SECONDS)


def _load_agent_log(scan: Scan, role: str, instance_id: str) -> str:
    try:
        return _read_agent_log(scan, role, instance_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Agent log not found") from None


def _read_agent_log(scan: Scan, role: str, instance_id: str) -> str:
    store = _artifact_store(scan)
    key = _agent_log_key(scan.id, role, instance_id)
    try:
        content = store.get_text(key)
    except ValueError:
        content = None
    if content is None:
        raise FileNotFoundError(key)
    return content


def _agent_log_key(scan_id: str, role: str, instance_id: str) -> str:
    return (
        f"agents/{quote(scan_id, safe='')}/{quote(role, safe='')}/"
        f"{quote(instance_id, safe='')}.jsonl"
    )


def _agent_directory(store: LocalArtifactStore, scan_id: str) -> Path:
    directory = (store.root / "agents" / scan_id).resolve()
    root = store.root.resolve()
    if directory != root and root not in directory.parents:
        return root / "__no_agent_logs__"
    return directory


def _artifact_store(scan: Scan) -> LocalArtifactStore:
    output_dir = scan.metadata.get("output_dir", ".quarry")
    if not isinstance(output_dir, str) or not output_dir:
        output_dir = ".quarry"
    return LocalArtifactStore(Path(output_dir) / "artifacts")


def _repository(request: Request) -> QuarryRepository:
    settings = getattr(request.app.state, "settings", None)
    if not isinstance(settings, QuarrySettings):
        settings = QuarrySettings()
    return QuarryRepository(settings.db_path)


def _load_scan(repository: QuarryRepository, scan_id: str) -> Scan:
    try:
        return repository.load_scan(scan_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Scan not found") from exc


def _load_action_events(
    repository: QuarryRepository, scan_id: str, instance_id: str
) -> list[WorkflowEvent]:
    return [
        event
        for event in repository.load_events(scan_id)
        if event.event_type == "agent.action_proposed"
        and event_matches_instance(event.payload, instance_id)
    ]
