from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, MutableMapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient, HTTPStatusError

from quarry.config import QuarrySettings
from quarry.schemas import (
    AgentFeedAgent,
    AgentFeedPage,
    Scan,
    ScanStatus,
    Target,
    WorkflowEvent,
    local_scan_profile,
)
from quarry_artifacts.local import LocalArtifactStore
from quarry_client.client import QuarryClient
from quarry_models.agent_log import AgentLogEvent, agent_log_key
from quarry_persistence import QuarryRepository
from quarry_server.app import create_app


@pytest.fixture
async def agent_feed_context(tmp_path: Path) -> AsyncGenerator[tuple[QuarryClient, Path, Path]]:
    app = create_app()
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "scan-output"
    artifact_root = output_dir / "artifacts"
    app.state.settings = QuarrySettings(db_path=str(db_path))
    repository = QuarryRepository(db_path)
    now = datetime(2026, 1, 1, tzinfo=UTC)
    target = Target(
        id="target-1",
        workspace_id="local",
        repo_path="/repo",
        created_at=now,
    )
    scan = Scan(
        id="scan-1",
        workspace_id="local",
        target_id=target.id,
        requested_by="local-user",
        profile=local_scan_profile(),
        status=ScanStatus.RUNNING,
        created_at=now,
        metadata={"repo_path": "/repo", "output_dir": str(output_dir)},
    )
    repository.create_scan(scan, target)
    transport = ASGITransport(app=app)
    client = QuarryClient(base_url="http://test", transport=transport)
    try:
        yield client, artifact_root, db_path
    finally:
        await client.aclose()


def _record(
    event: str, *, iteration: int = 1, instance_id: str = "hunt-1", **fields: object
) -> bytes:
    typed_fields = cast("dict[str, Any]", fields)
    return (
        AgentLogEvent(
            instance_id=instance_id,
            timestamp=datetime(2026, 1, 1, tzinfo=UTC),
            event=event,  # type: ignore[arg-type]
            iteration=iteration,
            **typed_fields,
        )
        .model_dump_json(exclude_none=True)
        .encode()
        + b"\n"
    )


def _append(
    artifact_root: Path,
    data: bytes,
    *,
    role: str = "hunt",
    instance_id: str = "hunt-1",
) -> None:
    LocalArtifactStore(artifact_root).append_bytes(
        agent_log_key("scan-1", role, instance_id),
        data,
        kind="agent_log",  # type: ignore[arg-type]
        content_type="application/x-ndjson",
    )


async def test_agent_feed_lists_agents_and_paginates_by_log_sequence(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    client, artifact_root, _db_path = agent_feed_context
    _append(artifact_root, _record("tool_call", tool_name="read_file", inputs={"path": "a.py"}))
    _append(artifact_root, _record("tool_result", output="first result"))
    _append(artifact_root, b"not valid json\n")
    second_log = (
        AgentLogEvent(
            instance_id="validate-2",
            timestamp=datetime(2026, 1, 1, tzinfo=UTC),
            event="stop",
            iteration=1,
            stop_reason="final_answer",
            iterations_used=1,
        )
        .model_dump_json(exclude_none=True)
        .encode()
        + b"\n"
    )
    LocalArtifactStore(artifact_root).append_bytes(
        agent_log_key("scan-1", "validate", "validate-2"),
        second_log,
        kind="agent_log",  # type: ignore[arg-type]
        content_type="application/x-ndjson",
    )

    agents = await client.list_scan_agents("scan-1")

    assert agents == [
        AgentFeedAgent(
            role="hunt",
            instance_id="hunt-1",
            record_count=2,
            state="running",
            iteration_count=1,
        ),
        AgentFeedAgent(
            role="validate",
            instance_id="validate-2",
            record_count=1,
            state="finished",
            iteration_count=1,
        ),
    ]
    first = await client.get_agent_feed_page("scan-1", "hunt", "hunt-1", after_seq=0)
    assert isinstance(first, AgentFeedPage)
    assert [row.seq for row in first.rows] == [1]
    assert first.rows[0].status == "ok"
    assert first.rows[0].output == "first result"
    assert first.next_seq == 3
    assert first.skipped == 1

    _append(artifact_root, _record("tool_call", iteration=2, tool_name="grep", inputs={}))
    second = await client.get_agent_feed_page("scan-1", "hunt", "hunt-1", after_seq=first.next_seq)
    assert [row.seq for row in second.rows] == [4]
    assert second.rows[0].status == "running"
    assert second.next_seq == 4

    beyond_end = await client.get_agent_feed_page("scan-1", "hunt", "hunt-1", after_seq=20)
    assert beyond_end.rows == []
    assert beyond_end.next_seq == 20


async def test_agent_feed_unknown_agent_returns_404(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    client, _artifact_root, _db_path = agent_feed_context

    with pytest.raises(HTTPStatusError) as error:
        await client.get_agent_feed_page("scan-1", "hunt", "missing", after_seq=0)

    assert error.value.response.status_code == 404


async def test_agent_feed_page_refuses_a_limit_over_the_cap(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    client, _artifact_root, _db_path = agent_feed_context

    with pytest.raises(HTTPStatusError) as error:
        await client.get_agent_feed_page("scan-1", "hunt", "hunt-1", limit=1001)

    assert error.value.response.status_code == 422


async def test_agent_feed_page_serves_a_result_for_a_call_before_the_cursor(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    client, artifact_root, _db_path = agent_feed_context
    _append(
        artifact_root,
        _record("tool_call", tool_name="read_file", inputs={}, tool_call_id="c1"),
    )

    first = await client.get_agent_feed_page("scan-1", "hunt", "hunt-1", after_seq=0)
    assert [(row.seq, row.status) for row in first.rows] == [(1, "running")]
    assert first.next_seq == 1

    _append(artifact_root, _record("tool_result", output="done", tool_call_id="c1", ok=True))
    second = await client.get_agent_feed_page("scan-1", "hunt", "hunt-1", after_seq=first.next_seq)

    assert [(row.seq, row.updated_seq, row.status, row.output) for row in second.rows] == [
        (1, 2, "ok", "done")
    ]
    assert second.next_seq == 2


async def test_agent_feed_stream_frames_carry_the_row_sequence(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    _client, artifact_root, db_path = agent_feed_context
    _append(artifact_root, _record("tool_call", tool_name="read_file", inputs={}))
    _append(artifact_root, _record("tool_result", output="done"))
    _append(artifact_root, _record("stop", stop_reason="final_answer", iterations_used=1))

    app = create_app()
    app.state.settings = QuarrySettings(db_path=str(db_path))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as raw:
        response = await raw.get(
            "/scans/scan-1/agents/hunt/hunt-1/events",
            headers={"Accept": "text/event-stream"},
        )

    assert "id: 2\r\ndata: {" in response.text
    assert "id: 3\r\ndata: {" in response.text


async def test_agent_feed_stream_serves_an_appended_line_live(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    _client, artifact_root, db_path = agent_feed_context
    _append(artifact_root, _record("tool_call", tool_name="read_file", inputs={}))
    app = create_app()
    app.state.settings = QuarrySettings(db_path=str(db_path))
    chunks: list[bytes] = []
    disconnected = asyncio.Event()

    async def receive() -> dict[str, Any]:
        await disconnected.wait()
        return {"type": "http.disconnect"}

    async def send(message: MutableMapping[str, Any]) -> None:
        if message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    task = asyncio.create_task(app(_feed_scope(app), receive, send))
    try:
        await _wait_for_streamed(chunks, "id: 1")
        _append(artifact_root, _record("tool_result", output="done"))
        await _wait_for_streamed(chunks, "id: 2")
        _append(artifact_root, _record("stop", stop_reason="final_answer", iterations_used=1))
        await asyncio.wait_for(task, timeout=10)
    finally:
        disconnected.set()
        if not task.done():
            task.cancel()

    streamed = b"".join(chunks).decode()
    assert '"status":"ok"' in streamed
    assert "id: 3" in streamed
    assert '"kind":"stop"' in streamed


def _feed_scope(app: FastAPI) -> dict[str, Any]:
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/scans/scan-1/agents/hunt/hunt-1/events",
        "raw_path": b"/scans/scan-1/agents/hunt/hunt-1/events",
        "query_string": b"",
        "root_path": "",
        "headers": [(b"accept", b"text/event-stream"), (b"host", b"test")],
        "server": ("test", 80),
        "client": ("127.0.0.1", 123),
        "app": app,
    }


async def _wait_for_streamed(chunks: list[bytes], needle: str, *, timeout: float = 10.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while needle not in b"".join(chunks).decode():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError(f"{needle!r} was not streamed: {b''.join(chunks)!r}")
        await asyncio.sleep(0.05)


async def test_agent_feed_stream_resume_has_no_gap_or_duplicate(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    client, artifact_root, db_path = agent_feed_context
    _append(
        artifact_root,
        _record("tool_call", tool_name="read_file", inputs={}, tool_call_id="c1"),
    )
    _append(artifact_root, _record("tool_result", output="done", tool_call_id="c1", ok=True))
    QuarryRepository(db_path).update_scan_status("scan-1", ScanStatus.COMPLETED)

    first_rows = [row async for row in client.stream_agent_feed("scan-1", "hunt", "hunt-1")]
    assert [(row.seq, row.updated_seq, row.output) for row in first_rows] == [(1, 2, "done")]
    assert client.last_agent_feed_seq == 2

    _append(artifact_root, _record("model_call", iteration=3, reasoning_text="Check the call site"))
    resumed_rows = [row async for row in client.stream_agent_feed("scan-1", "hunt", "hunt-1")]
    assert [(row.seq, row.kind, row.reasoning_text) for row in resumed_rows] == [
        (3, "reasoning", "Check the call site")
    ]
    assert client.last_agent_feed_seq == 3


async def test_agent_feed_page_is_not_a_stream_without_accept_header(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    _client, artifact_root, db_path = agent_feed_context
    _append(artifact_root, _record("stop", stop_reason="final_answer", iterations_used=1))
    app = create_app()
    app.state.settings = QuarrySettings(db_path=str(db_path))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as raw:
        response = await raw.get("/scans/scan-1/agents/hunt/hunt-1/events")

    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["rows"][0]["kind"] == "stop"


async def test_agent_feed_stream_yields_rows_and_remembers_frame_sequence(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    client, artifact_root, _db_path = agent_feed_context
    _append(artifact_root, _record("tool_call", tool_name="read_file", inputs={}))
    _append(artifact_root, _record("tool_result", output="done"))
    _append(
        artifact_root,
        _record("stop", iteration=1, stop_reason="final_answer", iterations_used=1),
    )

    rows = [row async for row in client.stream_agent_feed("scan-1", "hunt", "hunt-1")]

    assert [(row.seq, row.kind) for row in rows] == [(1, "tool_call"), (3, "stop")]
    assert client.last_agent_feed_seq == 3


async def test_agent_feed_page_attaches_events_stored_before_the_instance_id(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    client, artifact_root, db_path = agent_feed_context
    _append(
        artifact_root,
        _record(
            "tool_call",
            instance_id="recon-1",
            tool_name="grep",
            inputs={"pattern": "handler", "path": "app.py"},
        ),
        role="recon",
        instance_id="recon-1",
    )
    repository = QuarryRepository(db_path)
    repository.append_event(
        WorkflowEvent(
            id="action-event-1",
            scan_id="scan-1",
            workspace_id="local",
            event_type="agent.action_proposed",
            payload={
                "agent_kind": "recon",
                "iteration": "1",
                "tool_name": "grep",
                "reasoning_summary": "The request handler in app.py:1 maps the query input",
                "scrubber_hits": 0,
                "check_result": {"passed": True, "failed_checks": []},
                "reasoning_retries": 0,
            },
            created_at=datetime(2026, 1, 1, tzinfo=UTC),
        )
    )

    page = await client.get_agent_feed_page("scan-1", "recon", "recon-1", after_seq=0)

    assert [(row.kind, row.tool_name, row.reasoning_summary) for row in page.rows] == [
        ("tool_call", "grep", "The request handler in app.py:1 maps the query input")
    ]


async def test_agent_feed_attaches_action_reasoning_to_its_own_instance_only(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    client, artifact_root, db_path = agent_feed_context
    auth_summary = "AUTH-HYPOTHESIS: the login handler parses the query string"
    net_summary = "NET-HYPOTHESIS: the socket layer routes by host header"
    for instance_id in ("recon-auth", "recon-net"):
        _append(
            artifact_root,
            _record(
                "tool_call",
                instance_id=instance_id,
                tool_name="grep",
                inputs={"pattern": "handler", "path": "app.py"},
            ),
            role="recon",
            instance_id=instance_id,
        )
    _append(
        artifact_root,
        _record(
            "tool_call",
            instance_id="recon-auth",
            iteration=2,
            tool_name="grep",
            inputs={"pattern": "session", "path": "app.py"},
        ),
        role="recon",
        instance_id="recon-auth",
    )
    repository = QuarryRepository(db_path)
    now = datetime(2026, 1, 1, tzinfo=UTC)
    for event_id, instance_id, summary, seconds in (
        ("event-auth", "recon-auth", auth_summary, 1),
        ("event-net", "recon-net", net_summary, 2),
    ):
        repository.append_event(
            WorkflowEvent(
                id=event_id,
                scan_id="scan-1",
                workspace_id="local",
                event_type="agent.action_proposed",
                payload={
                    "agent_kind": "recon",
                    "instance_id": instance_id,
                    "iteration": "1",
                    "tool_name": "grep",
                    "reasoning_summary": summary,
                    "scrubber_hits": 0,
                    "check_result": {"passed": True, "failed_checks": []},
                    "reasoning_retries": 0,
                },
                created_at=now + timedelta(seconds=seconds),
            )
        )

    auth_page = await client.get_agent_feed_page("scan-1", "recon", "recon-auth", after_seq=0)
    net_page = await client.get_agent_feed_page("scan-1", "recon", "recon-net", after_seq=0)

    assert [(row.seq, row.reasoning_summary) for row in auth_page.rows] == [
        (1, auth_summary),
        (2, None),
    ]
    assert [(row.seq, row.reasoning_summary) for row in net_page.rows] == [(1, net_summary)]


async def test_agent_feed_prefers_the_instance_event_over_a_legacy_one(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    client, artifact_root, db_path = agent_feed_context
    _append(
        artifact_root,
        _record(
            "tool_call",
            instance_id="recon-1",
            tool_name="grep",
            inputs={"pattern": "handler"},
        ),
        role="recon",
        instance_id="recon-1",
    )
    repository = QuarryRepository(db_path)
    now = datetime(2026, 1, 1, tzinfo=UTC)
    events: list[tuple[str, dict[str, Any], int]] = [
        (
            "event-own",
            {
                "agent_kind": "recon",
                "instance_id": "recon-1",
                "iteration": "1",
                "tool_name": "grep",
                "reasoning_summary": "OWN-HYPOTHESIS: the handler parses the query string",
                "scrubber_hits": 0,
                "check_result": {"passed": True, "failed_checks": []},
                "reasoning_retries": 0,
            },
            1,
        ),
        (
            "event-legacy",
            {
                "agent_kind": "recon",
                "iteration": "1",
                "tool_name": "grep",
                "reasoning_summary": "LEGACY-HYPOTHESIS: stored before instance ids",
                "scrubber_hits": 0,
                "check_result": {"passed": True, "failed_checks": []},
                "reasoning_retries": 0,
            },
            2,
        ),
    ]
    for event_id, payload, seconds in events:
        repository.append_event(
            WorkflowEvent(
                id=event_id,
                scan_id="scan-1",
                workspace_id="local",
                event_type="agent.action_proposed",
                payload=payload,
                created_at=now + timedelta(seconds=seconds),
            )
        )

    page = await client.get_agent_feed_page("scan-1", "recon", "recon-1", after_seq=0)

    assert [row.reasoning_summary for row in page.rows] == [
        "OWN-HYPOTHESIS: the handler parses the query string"
    ]


async def test_agent_feed_page_leaves_action_reasoning_empty_without_events(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    client, artifact_root, _db_path = agent_feed_context
    _append(artifact_root, _record("tool_call", tool_name="grep", inputs={"pattern": "q"}))

    page = await client.get_agent_feed_page("scan-1", "hunt", "hunt-1", after_seq=0)

    assert [row.reasoning_summary for row in page.rows] == [None]


async def test_agent_feed_serves_the_same_rows_on_page_stream_and_finished_replay(
    agent_feed_context: tuple[QuarryClient, Path, Path],
) -> None:
    client, artifact_root, db_path = agent_feed_context
    _append(artifact_root, _record("model_call", reasoning_text="Check the handler"))
    _append(
        artifact_root,
        _record(
            "tool_call",
            tool_name="grep",
            inputs={"pattern": "q"},
            tool_call_id="call-1",
        ),
    )
    _append(
        artifact_root,
        _record("tool_result", output="app.py:1:def handler", tool_call_id="call-1", ok=True),
    )
    _append(artifact_root, _record("stop", stop_reason="final_answer", iterations_used=1))

    page = await client.get_agent_feed_page("scan-1", "hunt", "hunt-1", after_seq=0)
    streamed = [
        row async for row in client.stream_agent_feed("scan-1", "hunt", "hunt-1", after_seq=0)
    ]
    QuarryRepository(db_path).update_scan_status("scan-1", ScanStatus.COMPLETED)
    replayed = [
        row async for row in client.stream_agent_feed("scan-1", "hunt", "hunt-1", after_seq=0)
    ]

    assert page.rows == streamed == replayed
