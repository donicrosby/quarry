"""Live agent activity screen: the per-agent transcript streamed over the feed API."""

from __future__ import annotations

import asyncio
from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.message import Message
from textual.screen import ModalScreen, Screen
from textual.widgets import DataTable, Footer, Header, Label, RichLog, Static
from textual.worker import Worker

from quarry.schemas import AgentFeedAgent, AgentFeedRow
from quarry_client.client import QuarryClient

#: Rows the transcript keeps in the display; the feed remains the source of the rest.
TRANSCRIPT_ROW_LIMIT = 1000
#: Characters of a row's text the transcript shows before cutting with the marker.
PREVIEW_LIMIT = 500
TRUNCATION_MARKER = "…[truncated]"
#: The stage stream's cadence, reused for the scan refresh and the feed fallback.
POLL_INTERVAL_SECONDS = 1.0
TERMINAL_SCAN_STATUSES = frozenset({"completed", "failed", "cancelled"})
STATUS_GLYPHS = {"ok": "✓", "failed": "✗", "running": "…"}
STOP_GLYPH = "■"


def format_round_label(metadata: dict[str, Any]) -> str | None:
    """Render the round counter from a Scan's metadata, or None pre-loop.

    ``coverage_round_index`` (0-based, updated every round) and
    ``max_coverage_rounds`` (set once at scan creation) are written by
    RunScanWorkflow. Older scans that predate the iterative-coverage-loop
    feature carry neither key — return None so the caller can leave the
    counter hidden rather than show a bogus round.
    """
    round_index = metadata.get("coverage_round_index")
    max_rounds = metadata.get("max_coverage_rounds")
    if round_index is None or max_rounds is None:
        return None
    return f"Round {int(round_index) + 1}/{int(max_rounds)}"


def row_sequence(row: AgentFeedRow) -> int:
    """The log line that most recently changed a projected row."""
    return row.updated_seq if row.updated_seq is not None else row.seq


def _preview(value: str) -> str:
    if len(value) <= PREVIEW_LIMIT:
        return value
    return value[: PREVIEW_LIMIT - len(TRUNCATION_MARKER)] + TRUNCATION_MARKER


def detail_text(row: AgentFeedRow) -> Text:
    """The full bounded text of one row, as the expand modal renders it."""
    body = row.reasoning_text or row.output or row.stop_reason or row.inputs_preview or ""
    text = Text(f"{row.kind} · seq {row.seq}\n\n")
    text.append(body)
    return text


def render_row_lines(row: AgentFeedRow) -> list[Text]:
    """The transcript lines for one projected row, bounded for the display."""
    if row.kind == "reasoning":
        return [Text(f"  {_preview(row.reasoning_text or '')}", style="dim")]
    if row.kind == "tool_call":
        lines: list[Text] = []
        if row.reasoning_summary:
            lines.append(Text(f"  ↳ {_preview(row.reasoning_summary)}", style="italic"))
        glyph = STATUS_GLYPHS.get(row.status or "running", STATUS_GLYPHS["running"])
        head = Text(f"  {glyph} {row.tool_name or 'tool'}")
        if row.inputs_preview:
            head.append(f"  {_preview(row.inputs_preview)}", style="dim")
        lines.append(head)
        if row.output is not None:
            lines.append(Text(f"      → {_preview(row.output)}", style="dim"))
        return lines
    if row.kind == "stop":
        return [Text(f"  {STOP_GLYPH} stopped: {row.stop_reason or 'unknown'}")]
    return []


class RowDetailScreen(ModalScreen[None]):
    """Expand one transcript row: its full bounded text."""

    BINDINGS = [Binding("escape,q,e", "dismiss", "Close", key_display="esc")]

    CSS = """
    RowDetailScreen {
        align: center middle;
    }
    #row-detail {
        width: 90%;
        height: 80%;
        overflow-y: auto;
        background: $surface;
        border: solid $accent;
        padding: 1 2;
    }
    """

    def __init__(self, row: AgentFeedRow) -> None:
        super().__init__()
        self.row = row

    def compose(self) -> ComposeResult:
        yield Static(detail_text(self.row), id="row-detail")


class LiveAgentScreen(Screen[None]):
    """The live agent view: stage header, agent list and the selected transcript."""

    BINDINGS = [
        Binding("escape,q", "app.pop_screen", "Back", key_display="esc/q"),
        Binding("f", "show_findings", "Findings", key_display="f"),
        Binding("e", "expand_row", "Expand", key_display="e"),
    ]

    CSS = """
    #live-header {
        height: 1;
        padding: 0 1;
        background: $panel;
    }
    #live-body {
        height: 1fr;
    }
    #agent-table {
        width: 44;
        height: 1fr;
        border: solid $accent;
    }
    #transcript {
        width: 1fr;
        height: 1fr;
        border: solid $accent;
    }
    """

    class ShowFindings(Message):
        def __init__(self, scan_id: str) -> None:
            super().__init__()
            self.scan_id = scan_id

    def __init__(self, client: QuarryClient, scan_id: str) -> None:
        super().__init__()
        self.client = client
        self.scan_id = scan_id
        self.scan_status: str | None = None
        self.stage: str | None = None
        self.round_label: str | None = None
        self.agents: list[AgentFeedAgent] = []
        self._finished = False
        self._selected_agent: tuple[str, str] | None = None
        self._agents_signature: list[tuple[str, str, str, int]] = []
        self._rows_by_seq: dict[int, AgentFeedRow] = {}
        self._displayed_rows: list[AgentFeedRow] = []
        self._last_seq = 0
        self._follow_worker: Worker[None] | None = None
        self._refresh_worker: Worker[None] | None = None

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Label("", id="live-header")
        with Horizontal(id="live-body"):
            table = DataTable[str](id="agent-table", cursor_type="row")
            table.add_columns("Role", "Instance", "State", "Iterations")
            yield table
            yield RichLog(id="transcript", markup=False, wrap=True)
        yield Footer()

    async def on_mount(self) -> None:
        await self._refresh_scan()
        await self._refresh_agents()
        if not self._finished:
            self._refresh_worker = self.run_worker(self._refresh_forever(), name="agent-refresh")
            self._follow_worker = self.run_worker(self._follow_forever(), name="agent-follow")

    # -- feed reading -----------------------------------------------------

    async def follow_once(self) -> None:
        """One tail pass: stream from the cursor, falling back to the page on a drop."""
        agent = self._selected_agent
        if agent is None or self._finished:
            return
        role, instance_id = agent
        if self._agent_state(agent) == "running":
            try:
                async for row in self.client.stream_agent_feed(
                    self.scan_id, role, instance_id, after_seq=self._last_seq
                ):
                    if self._selected_agent != agent:
                        return
                    self._apply_row(row)
            except Exception:
                # The stream dropped; the page from the remembered seq picks it up below.
                pass
            if self._selected_agent != agent:
                return
        await self._drain_page()

    def _agent_state(self, agent: tuple[str, str]) -> str | None:
        for entry in self.agents:
            if (entry.role, entry.instance_id) == agent:
                return entry.state
        return None

    async def _follow_forever(self) -> None:
        while True:
            await self.follow_once()
            if self._finished:
                return
            await asyncio.sleep(POLL_INTERVAL_SECONDS)

    async def _refresh_forever(self) -> None:
        while not self._finished:
            await asyncio.sleep(POLL_INTERVAL_SECONDS)
            await self._refresh_scan()
            await self._refresh_agents()

    async def _drain_page(self) -> None:
        """Poll the page from the remembered seq until no line number advances."""
        agent = self._selected_agent
        if agent is None:
            return
        role, instance_id = agent
        while True:
            before = self._last_seq
            try:
                page = await self.client.get_agent_feed_page(
                    self.scan_id, role, instance_id, after_seq=before
                )
            except Exception:
                return
            if self._selected_agent != agent:
                return
            for row in page.rows:
                self._apply_row(row)
            if page.next_seq <= before:
                return
            self._last_seq = max(self._last_seq, page.next_seq)

    # -- state refresh ----------------------------------------------------

    async def _refresh_scan(self) -> None:
        try:
            scan = await self.client.get_scan(self.scan_id)
        except Exception:
            return
        self.scan_status = scan.status.value
        self.round_label = format_round_label(scan.metadata)
        self._finished = self.scan_status in TERMINAL_SCAN_STATUSES
        try:
            stage_payload = await self.client.get_scan_status(self.scan_id)
        except Exception:
            stage_payload = {}
        stage = stage_payload.get("stage")
        if isinstance(stage, str):
            self.stage = stage
        self._update_header()

    async def _refresh_agents(self) -> None:
        try:
            agents = await self.client.list_scan_agents(self.scan_id)
        except Exception:
            return
        signature = [(a.role, a.instance_id, a.state, a.iteration_count) for a in agents]
        if signature == self._agents_signature:
            return
        self._agents_signature = signature
        self.agents = agents
        table = self.query_one(DataTable[str])
        table.clear()
        for agent in agents:
            table.add_row(agent.role, agent.instance_id, agent.state, str(agent.iteration_count))
        if self._selected_agent is None and agents:
            await self._select_agent(agents[0].role, agents[0].instance_id)

    async def _select_agent(self, role: str, instance_id: str) -> None:
        if self._selected_agent == (role, instance_id):
            return
        self._selected_agent = (role, instance_id)
        self._rows_by_seq.clear()
        self._displayed_rows.clear()
        self._last_seq = 0
        self.query_one(RichLog).clear()
        await self._drain_page()

    def _update_header(self) -> None:
        parts = [self.scan_id, self.stage or "stage pending"]
        if self.round_label:
            parts.append(self.round_label)
        self.query_one("#live-header", Label).update("  ·  ".join(parts))

    # -- rows and rendering -----------------------------------------------

    def _apply_row(self, row: AgentFeedRow) -> None:
        existing = self._rows_by_seq.get(row.seq)
        self._rows_by_seq[row.seq] = row
        is_tail = False
        if existing is None:
            is_tail = not self._displayed_rows or row.seq > self._displayed_rows[-1].seq
            self._displayed_rows.append(row)
            self._displayed_rows.sort(key=lambda item: item.seq)
        else:
            for index, item in enumerate(self._displayed_rows):
                if item.seq == row.seq:
                    self._displayed_rows[index] = row
                    break
        overflow = len(self._displayed_rows) > TRANSCRIPT_ROW_LIMIT
        if overflow:
            self._trim_rows()
        if existing is not None or not is_tail or overflow:
            self._redraw()
        else:
            self._write_row(row)
        self._last_seq = max(self._last_seq, row_sequence(row))

    def _trim_rows(self) -> None:
        if len(self._displayed_rows) <= TRANSCRIPT_ROW_LIMIT:
            return
        removed, self._displayed_rows = (
            self._displayed_rows[:-TRANSCRIPT_ROW_LIMIT],
            self._displayed_rows[-TRANSCRIPT_ROW_LIMIT:],
        )
        for row in removed:
            self._rows_by_seq.pop(row.seq, None)

    def _write_row(self, row: AgentFeedRow) -> None:
        log = self.query_one(RichLog)
        for line in render_row_lines(row):
            log.write(line)

    def _redraw(self) -> None:
        log = self.query_one(RichLog)
        log.clear()
        for row in self._displayed_rows:
            for line in render_row_lines(row):
                log.write(line)

    def displayed_rows(self) -> list[AgentFeedRow]:
        """The rows currently drawn in the transcript."""
        return list(self._displayed_rows)

    def _expandable_row(self) -> AgentFeedRow | None:
        for row in reversed(self._displayed_rows):
            if row.kind == "reasoning" or (row.kind == "tool_call" and row.output is not None):
                return row
        return self._displayed_rows[-1] if self._displayed_rows else None

    # -- actions ----------------------------------------------------------

    async def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "agent-table":
            return
        if 0 <= event.cursor_row < len(self.agents):
            agent = self.agents[event.cursor_row]
            await self._select_agent(agent.role, agent.instance_id)

    def action_show_findings(self) -> None:
        self.post_message(self.ShowFindings(self.scan_id))

    def action_expand_row(self) -> None:
        row = self._expandable_row()
        if row is not None:
            self.app.push_screen(RowDetailScreen(row))
