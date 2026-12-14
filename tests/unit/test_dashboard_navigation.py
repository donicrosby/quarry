from quarry_tui.screens.dashboard import Dashboard


async def test_scan_selected_message_carries_scan_id_and_status() -> None:
    msg = Dashboard.ScanSelected("scan-abc", "running")
    assert msg.scan_id == "scan-abc"
    assert msg.status == "running"
