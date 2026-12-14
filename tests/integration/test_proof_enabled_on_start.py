"""Integration: a started scan can enable the prove loop, and records the flag.

The run records the flag on the scan row it creates — the same record that
carries the current run's workflow id — and a resume reads it back from there.
A request that leaves the flag off records nothing, so a resume of that scan
stays off too.
"""

from __future__ import annotations

import asyncio
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from temporalio.client import Client
from temporalio.worker import Worker

from quarry.config import QuarrySettings
from quarry.schemas import Scan
from quarry_persistence import QuarryRepository
from quarry_server.app import create_app


def _api_app(temporal_client: Client, db_path: Path) -> FastAPI:
    app = create_app(no_worker=True)
    app.state.temporal_client = temporal_client
    app.state.settings = QuarrySettings(db_path=str(db_path))
    return app


def _create_small_repo(repo_path: Path) -> Path:
    """A directory the start can point at; the run is cancelled before it reads it."""
    repo_path.mkdir()
    (repo_path / "app.py").write_text("def main():\n    return 0\n", encoding="utf-8")
    return repo_path


def _load_scan(db_path: Path, scan_id: str) -> Scan | None:
    try:
        return QuarryRepository(db_path).load_scan(scan_id)
    except ValueError:
        return None


async def _wait_for_created_scan(
    db_path: Path, scan_id: str, *, timeout_seconds: float = 60.0
) -> Scan:
    """Wait for the run to create its scan row.

    The row is created with the run's own metadata in one write, so the first
    row that carries a workflow id carries the proof record too.
    """
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        scan = _load_scan(db_path, scan_id)
        if scan is not None and scan.metadata.get("workflow_id"):
            return scan
        await asyncio.sleep(0.05)
    pytest.fail(f"scan {scan_id} was never created")


async def _cancel_and_settle(handle: Any) -> None:
    with suppress(Exception):
        await handle.cancel()
    with suppress(Exception):
        await asyncio.wait_for(handle.result(), timeout=60)


async def test_a_started_scan_enabling_proof_records_the_flag(
    temporal_client: Client,
    temporal_worker: Worker,
    tmp_path: Path,
) -> None:
    """scan-orchestration › A request with the flag runs PROVE."""
    repo_path = _create_small_repo(tmp_path / "repo")
    db_path = tmp_path / "quarry.db"
    app = _api_app(temporal_client, db_path)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/scans", json={"repo_path": str(repo_path), "proof_enabled": True}
        )

        assert response.status_code == 201
        scan_id = response.json()["scan_id"]
        handle = temporal_client.get_workflow_handle(f"quarry-scan-{scan_id}")
        scan = await _wait_for_created_scan(db_path, scan_id)
        assert scan.metadata.get("proof_enabled") is True
        await _cancel_and_settle(handle)


async def test_a_started_scan_without_the_flag_records_nothing(
    temporal_client: Client,
    temporal_worker: Worker,
    tmp_path: Path,
) -> None:
    """The flag is the sole authority: no flag, no record, PROVE stays off."""
    repo_path = _create_small_repo(tmp_path / "repo")
    db_path = tmp_path / "quarry.db"
    app = _api_app(temporal_client, db_path)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/scans", json={"repo_path": str(repo_path)})

        assert response.status_code == 201
        scan_id = response.json()["scan_id"]
        handle = temporal_client.get_workflow_handle(f"quarry-scan-{scan_id}")
        scan = await _wait_for_created_scan(db_path, scan_id)
        assert "proof_enabled" not in scan.metadata
        await _cancel_and_settle(handle)
