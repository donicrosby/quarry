"""Pilot tests for the live agent screen: rendering, follow, replay and expand."""

from __future__ import annotations

from typing import cast

import pytest
from textual.widgets import DataTable, RichLog, Static

from quarry.schemas import ScanStatus
from quarry_tui.screens.live_agent import (
    TRANSCRIPT_ROW_LIMIT,
    RowDetailScreen,
    format_round_label,
)
from tests.unit.live_view_fakes import (
    FakeFeedClient,
    make_agent,
    make_app,
    make_scan,
    open_live,
    reasoning_row,
    settle,
    stop_row,
    tool_row,
    transcript_text,
)


class TestFormatRoundLabel:
    def test_formats_round_and_cap(self) -> None:
        label = format_round_label({"coverage_round_index": 1, "max_coverage_rounds": 3})
        assert label == "Round 2/3"

    def test_zeroth_round_displays_as_round_one(self) -> None:
        label = format_round_label({"coverage_round_index": 0, "max_coverage_rounds": 3})
        assert label == "Round 1/3"

    def test_missing_round_index_returns_none(self) -> None:
        assert format_round_label({"max_coverage_rounds": 3}) is None

    def test_missing_max_rounds_returns_none(self) -> None:
        assert format_round_label({"coverage_round_index": 0}) is None

    def test_empty_metadata_returns_none(self) -> None:
        assert format_round_label({}) is None


class TestLiveAgentScreen:
    async def test_header_shows_scan_id_stage_and_round_label(self) -> None:
        fake = FakeFeedClient(
            scan=make_scan(metadata={"coverage_round_index": 1, "max_coverage_rounds": 3}),
            agents=[make_agent()],
            rows={("hunt", "hunt-1"): [reasoning_row(1, "Watching the login flow.")]},
            stage="HUNT",
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            await settle(pilot, lambda: screen.round_label is not None)
            header = screen.query_one("#live-header", Static)
            text = str(header.content)
            assert "scan-1" in text
            assert "HUNT" in text
            assert "Round 2/3" in text

    async def test_agent_list_shows_role_instance_state_and_iterations(self) -> None:
        fake = FakeFeedClient(
            scan=make_scan(),
            agents=[
                make_agent("hunt", "hunt-1", state="running", iteration_count=3),
                make_agent("validate", "validate-1", state="finished", iteration_count=5),
            ],
            rows={},
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            await settle(pilot, lambda: len(screen.agents) == 2)
            table = cast(DataTable[str], screen.query_one("#agent-table"))
            assert table.row_count == 2
            assert table.get_row_at(0) == ["hunt", "hunt-1", "running", "3"]
            assert table.get_row_at(1) == ["validate", "validate-1", "finished", "5"]

    async def test_screen_renders_one_row_per_record_with_its_glyph(self) -> None:
        rows = [
            reasoning_row(1, "Looking at the login flow."),
            tool_row(2, "read_file", status="ok", output="file body", updated_seq=3),
            tool_row(4, "shell", status="failed", output="denied", updated_seq=5),
            tool_row(6, "grep", status="running"),
            stop_row(7),
        ]
        fake = FakeFeedClient(
            scan=make_scan(), agents=[make_agent()], rows={("hunt", "hunt-1"): rows}
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            await settle(pilot, lambda: len(screen.displayed_rows()) == 5)
            await pilot.pause()
            text = transcript_text(screen)
            assert "Looking at the login flow." in text
            assert text.count("✓ read_file") == 1
            assert text.count("✗ shell") == 1
            assert text.count("… grep") == 1
            assert "final_answer" in text
            assert text.count("read_file") == 1
            assert text.count("shell") == 1

    async def test_reasoning_row_renders_dim(self) -> None:
        fake = FakeFeedClient(
            scan=make_scan(),
            agents=[make_agent()],
            rows={("hunt", "hunt-1"): [reasoning_row(1, "Watching the login flow.")]},
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            await settle(pilot, lambda: len(screen.displayed_rows()) == 1)
            await pilot.pause()
            log = screen.query_one("#transcript", RichLog)
            line = next(strip for strip in log.lines if "Watching the login flow." in strip.text)
            assert any(
                segment.style is not None and segment.style.dim
                for segment in line
                if "Watching" in segment.text
            )

    async def test_over_long_output_is_cut_with_the_marker(self) -> None:
        long_output = "A" * 3000
        fake = FakeFeedClient(
            scan=make_scan(),
            agents=[make_agent()],
            rows={
                ("hunt", "hunt-1"): [
                    tool_row(1, "read_file", status="ok", output=long_output, updated_seq=2)
                ]
            },
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            await settle(pilot, lambda: len(screen.displayed_rows()) == 1)
            await pilot.pause()
            log = screen.query_one("#transcript", RichLog)
            transcript = transcript_text(screen)
            assert "…[truncated]" in transcript
            assert len(transcript) < len(long_output)
            output_lines = [strip for strip in log.lines if "AAAA" in strip.text]
            assert output_lines
            assert "…[truncated]" in output_lines[-1].text

    async def test_expand_shows_the_full_bounded_text(self) -> None:
        long_output = "B" * 3000
        fake = FakeFeedClient(
            scan=make_scan(),
            agents=[make_agent()],
            rows={
                ("hunt", "hunt-1"): [
                    tool_row(1, "read_file", status="ok", output=long_output, updated_seq=2)
                ]
            },
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            await settle(pilot, lambda: len(screen.displayed_rows()) == 1)
            await pilot.press("e")
            await pilot.pause()
            assert isinstance(app.screen, RowDetailScreen)
            detail = app.screen.query_one("#row-detail", Static)
            assert long_output in str(detail.content)

    async def test_transcript_keeps_only_the_most_recent_rows(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import quarry_tui.screens.live_agent as live_agent

        monkeypatch.setattr(live_agent, "TRANSCRIPT_ROW_LIMIT", 3)
        rows = [tool_row(seq, f"tool-{seq}", status="running") for seq in range(1, 6)]
        fake = FakeFeedClient(
            scan=make_scan(), agents=[make_agent()], rows={("hunt", "hunt-1"): rows}
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            await settle(pilot, lambda: len(screen.displayed_rows()) == 3)
            await pilot.pause()
            names = [row.tool_name for row in screen.displayed_rows()]
            assert names == ["tool-3", "tool-4", "tool-5"]
            text = transcript_text(screen)
            assert "tool-1" not in text
            assert "tool-5" in text

    async def test_selecting_another_agent_switches_the_transcript(self) -> None:
        fake = FakeFeedClient(
            scan=make_scan(),
            agents=[make_agent("hunt", "hunt-1"), make_agent("validate", "validate-1")],
            rows={
                ("hunt", "hunt-1"): [reasoning_row(1, "hunt hypothesis")],
                ("validate", "validate-1"): [reasoning_row(1, "validate hypothesis")],
            },
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            await settle(pilot, lambda: len(screen.displayed_rows()) == 1)
            table = cast(DataTable[str], screen.query_one("#agent-table"))
            table.focus()
            await pilot.press("down")
            await pilot.press("enter")
            await settle(
                pilot,
                lambda: any(
                    row.reasoning_text == "validate hypothesis" for row in screen.displayed_rows()
                ),
            )
            await pilot.pause()
            assert "validate hypothesis" in transcript_text(screen)

    async def test_following_appends_new_rows_and_upserts_a_result(self) -> None:
        fake = FakeFeedClient(
            scan=make_scan(), agents=[make_agent()], rows={("hunt", "hunt-1"): []}
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            assert screen.displayed_rows() == []
            fake.rows[("hunt", "hunt-1")] = [tool_row(1, "read_file", status="running")]
            await screen.follow_once()
            await pilot.pause()
            assert [row.seq for row in screen.displayed_rows()] == [1]
            assert "… read_file" in transcript_text(screen)
            fake.rows[("hunt", "hunt-1")] = [
                tool_row(1, "read_file", status="ok", output="file body", updated_seq=2)
            ]
            await screen.follow_once()
            await pilot.pause()
            assert len(screen.displayed_rows()) == 1
            text = transcript_text(screen)
            assert "✓ read_file" in text
            assert "→ file body" in text

    async def test_finished_scan_replays_across_page_boundaries(self) -> None:
        rows = [tool_row(seq, f"tool-{seq}", status="running") for seq in range(1, 251)]
        fake = FakeFeedClient(
            scan=make_scan(ScanStatus.COMPLETED),
            agents=[make_agent(state="finished")],
            rows={("hunt", "hunt-1"): rows},
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            await settle(pilot, lambda: len(screen.displayed_rows()) == 250)
            assert [row.seq for row in screen.displayed_rows()] == list(range(1, 251))
            assert len(fake.page_calls) >= 2

    async def test_finished_scan_replays_and_does_not_tail(self) -> None:
        rows = [reasoning_row(1, "old thought"), tool_row(2, "read_file", status="ok"), stop_row(3)]
        fake = FakeFeedClient(
            scan=make_scan(ScanStatus.COMPLETED),
            agents=[make_agent(state="finished")],
            rows={("hunt", "hunt-1"): rows},
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            await settle(pilot, lambda: len(screen.displayed_rows()) == 3)
            await pilot.pause()
            assert "old thought" in transcript_text(screen)
            assert fake.stream_calls == []
            await screen.follow_once()
            assert fake.stream_calls == []

    async def test_stream_drop_falls_back_to_the_page_and_resumes(self) -> None:
        rows = [tool_row(seq, f"tool-{seq}", status="running") for seq in range(1, 6)]
        fake = FakeFeedClient(
            scan=make_scan(),
            agents=[make_agent()],
            rows={("hunt", "hunt-1"): rows},
            stream_batch=2,
            page_batches=[0],
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            screen = await open_live(pilot, fake)
            # The stream serves two rows and drops; the page poll serves the rest.
            await settle(pilot, lambda: len(screen.displayed_rows()) == 5)
            await pilot.pause()
            names = [row.tool_name for row in screen.displayed_rows()]
            assert names == [f"tool-{seq}" for seq in range(1, 6)]
            text = transcript_text(screen)
            for seq in range(1, 6):
                assert text.count(f"tool-{seq}") == 1
            assert fake.stream_calls[0] == 0
            # The fallback page was polled from the last drawn row's sequence.
            assert 2 in fake.page_calls
            # A later pass reopens the stream from the remembered seq: no gap.
            await screen.follow_once()
            assert fake.stream_calls[1] == 5


def test_transcript_bound_is_reasonable() -> None:
    assert 100 <= TRANSCRIPT_ROW_LIMIT <= 5000
