"""Shared fakes and helpers for the live agent view's pilot tests."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from typing import Any, cast

from textual.pilot import Pilot
from textual.widgets import RichLog

from quarry.schemas import (
    AgentFeedAgent,
    AgentFeedPage,
    AgentFeedRow,
    Scan,
    ScanStatus,
    ScanSummary,
    local_scan_profile,
)
from quarry_client.client import FindingsResponse, QuarryClient
from quarry_tui.app import QuarryTuiApp
from quarry_tui.screens.live_agent import LiveAgentScreen


def row_sequence_of(row: AgentFeedRow) -> int:
    return row.updated_seq if row.updated_seq is not None else row.seq


def make_scan(
    status: ScanStatus = ScanStatus.RUNNING,
    metadata: dict[str, Any] | None = None,
) -> Scan:
    return Scan(
        id="scan-1",
        workspace_id="local",
        target_id="target-1",
        requested_by="local-user",
        profile=local_scan_profile(),
        status=status,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        metadata=metadata if metadata is not None else {},
    )


def make_scan_summary(scan_id: str = "scan-1", status: str = "running") -> ScanSummary:
    return ScanSummary(
        scan_id=scan_id,
        repo_path="/tmp/example-repo",
        status=status,
        profile_id="local",
        event_count=0,
        created_at="2026-01-01T00:00:00Z",
    )


def make_agent(
    role: str = "hunt",
    instance_id: str = "hunt-1",
    *,
    state: str = "running",
    iteration_count: int = 2,
    record_count: int = 4,
) -> AgentFeedAgent:
    return AgentFeedAgent(
        role=role,
        instance_id=instance_id,
        record_count=record_count,
        state=cast("Any", state),
        iteration_count=iteration_count,
    )


def tool_row(
    seq: int,
    name: str,
    *,
    status: str = "running",
    output: str | None = None,
    updated_seq: int | None = None,
) -> AgentFeedRow:
    return AgentFeedRow(
        seq=seq,
        updated_seq=updated_seq,
        kind="tool_call",
        tool_name=name,
        inputs_preview='{"path": "src/app.py"}',
        output=output,
        status=cast("Any", status),
    )


def reasoning_row(seq: int, text: str) -> AgentFeedRow:
    return AgentFeedRow(seq=seq, kind="reasoning", reasoning_text=text)


def stop_row(seq: int = 99) -> AgentFeedRow:
    return AgentFeedRow(seq=seq, kind="stop", stop_reason="final_answer")


class FakeFeedClient:
    """Stands in for QuarryClient: scans, stage, agent list, pages and the stream."""

    def __init__(
        self,
        *,
        scan: Scan | None = None,
        scans: list[ScanSummary] | None = None,
        agents: list[AgentFeedAgent] | None = None,
        rows: dict[tuple[str, str], list[AgentFeedRow]] | None = None,
        stage: str = "SCANNING",
        stream_batch: int | None = None,
        page_batches: list[int] | None = None,
        findings: FindingsResponse | None = None,
    ) -> None:
        self.scan = scan
        self.scans = scans if scans is not None else []
        self.agents = agents if agents is not None else []
        self.rows = rows if rows is not None else {}
        self.stage = stage
        self.stream_batch = stream_batch
        self.page_batches = page_batches
        self.findings: FindingsResponse = (
            findings if findings is not None else {"candidate_findings": [], "final_findings": []}
        )
        self.stream_calls: list[int] = []
        self.page_calls: list[int] = []

    async def list_scans(self) -> list[ScanSummary]:
        return self.scans

    async def get_scan(self, scan_id: str) -> Scan:
        if self.scan is None:
            raise ValueError(scan_id)
        return self.scan

    async def get_scan_status(self, scan_id: str) -> dict[str, Any]:
        return {"stage": self.stage}

    async def list_scan_agents(self, scan_id: str) -> list[AgentFeedAgent]:
        return self.agents

    async def get_findings(self, scan_id: str) -> FindingsResponse:
        return self.findings

    def _pending(self, role: str, instance_id: str, after_seq: int) -> list[AgentFeedRow]:
        rows = self.rows.get((role, instance_id), [])
        pending = [row for row in rows if row_sequence_of(row) > after_seq]
        return sorted(pending, key=row_sequence_of)

    async def get_agent_feed_page(
        self,
        scan_id: str,
        role: str,
        instance_id: str,
        *,
        after_seq: int = 0,
        limit: int = 200,
    ) -> AgentFeedPage:
        self.page_calls.append(after_seq)
        pending = self._pending(role, instance_id, after_seq)
        batch_limit = limit
        if self.page_batches:
            batch_limit = min(limit, self.page_batches.pop(0))
        served = pending[:batch_limit]
        next_seq = row_sequence_of(served[-1]) if served else after_seq
        return AgentFeedPage(rows=served, next_seq=next_seq, skipped=0)

    async def stream_agent_feed(
        self,
        scan_id: str,
        role: str,
        instance_id: str,
        *,
        after_seq: int | None = None,
    ) -> AsyncIterator[AgentFeedRow]:
        cursor = 0 if after_seq is None else after_seq
        self.stream_calls.append(cursor)
        pending = self._pending(role, instance_id, cursor)
        served = pending if self.stream_batch is None else pending[: self.stream_batch]
        for row in served:
            yield row


def make_app(fake: FakeFeedClient) -> QuarryTuiApp:
    app = QuarryTuiApp()
    app.client = cast(QuarryClient, fake)
    return app


async def settle(pilot: Pilot[None], predicate: Callable[[], bool]) -> None:
    for _ in range(200):
        await pilot.pause()
        if predicate():
            return
    raise AssertionError("condition did not settle within the pilot loop")


def transcript_text(screen: LiveAgentScreen) -> str:
    log = screen.query_one("#transcript", RichLog)
    return "\n".join(strip.text for strip in log.lines)


async def open_live(pilot: Pilot[None], fake: FakeFeedClient) -> LiveAgentScreen:
    screen = LiveAgentScreen(cast(QuarryClient, fake), "scan-1")
    pilot.app.push_screen(screen)
    await pilot.pause()
    return screen
