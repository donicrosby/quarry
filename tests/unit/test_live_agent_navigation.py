"""Pilot tests for scan-selection navigation into the live view and back."""

from __future__ import annotations

from typing import cast

from textual.widgets import DataTable

from quarry.schemas import ScanStatus
from quarry_tui.screens.dashboard import Dashboard
from quarry_tui.screens.findings import FindingsScreen
from quarry_tui.screens.live_agent import LiveAgentScreen
from tests.unit.live_view_fakes import (
    FakeFeedClient,
    make_agent,
    make_app,
    make_scan,
    make_scan_summary,
    open_live,
    reasoning_row,
    settle,
)


class TestLiveViewNavigation:
    async def test_running_scan_opens_the_live_view(self) -> None:
        fake = FakeFeedClient(
            scan=make_scan(),
            scans=[make_scan_summary(status="running")],
            agents=[make_agent()],
            rows={("hunt", "hunt-1"): [reasoning_row(1, "live thought")]},
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            table = cast(DataTable[str], app.query_one("#scan-table"))
            await settle(pilot, lambda: table.row_count == 1)
            table.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, LiveAgentScreen)

    async def test_finished_scan_opens_findings(self) -> None:
        fake = FakeFeedClient(
            scan=make_scan(ScanStatus.COMPLETED),
            scans=[make_scan_summary(status="completed")],
        )
        app = make_app(fake)
        async with app.run_test() as pilot:
            table = cast(DataTable[str], app.query_one("#scan-table"))
            await settle(pilot, lambda: table.row_count == 1)
            table.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, FindingsScreen)

    async def test_escape_returns_to_the_dashboard(self) -> None:
        fake = FakeFeedClient(scan=make_scan(), agents=[make_agent()], rows={})
        app = make_app(fake)
        async with app.run_test() as pilot:
            await open_live(pilot, fake)
            assert isinstance(app.screen, LiveAgentScreen)
            await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, LiveAgentScreen)
            assert app.screen.query(Dashboard)

    async def test_findings_binding_opens_findings(self) -> None:
        fake = FakeFeedClient(scan=make_scan(), agents=[make_agent()], rows={})
        app = make_app(fake)
        async with app.run_test() as pilot:
            await open_live(pilot, fake)
            await pilot.press("f")
            await pilot.pause()
            assert isinstance(app.screen, FindingsScreen)
