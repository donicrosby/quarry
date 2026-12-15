"""Integration: a started scan derives or overrides the prove loop, and records it.

The run records the resolved boolean on the scan row it creates — the same
record that carries the current run's workflow id — and a resume reads it back
from there. An unset flag derives from the request's image target (on with one,
off without); an explicit True or False overrides both ways and is recorded too.
"""

from __future__ import annotations

import asyncio
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from temporalio import activity
from temporalio.client import Client
from temporalio.worker import Worker

from quarry.config import QuarrySettings
from quarry.schemas import Scan
from quarry_activities.inputs import EnsureTargetImageInput, EnsureTargetImageResult
from quarry_activities.registry import discover_activities
from quarry_persistence import QuarryRepository
from quarry_server.app import create_app
from quarry_workflows.run_scan import RunScanWorkflow

_IMAGE_TARGET: dict[str, Any] = {
    "image": "example.com/target:1",
    "command": ["/bin/target", "{input}"],
    "time_limit_seconds": 5,
}


@activity.defn(name="ensure-target-image")
def _stub_ensure_target_image(inp: EnsureTargetImageInput) -> EnsureTargetImageResult:
    """Confirm image presence without touching a container engine."""
    return EnsureTargetImageResult(
        image=inp.image,
        image_id="sha256:" + "a" * 64,
        repo_digest=None,
        pulled=False,
    )


def _activity_name(fn: Any) -> str:
    defn = getattr(fn, "__temporal_activity_definition", None)
    return str(defn.name) if defn is not None else str(fn.__name__)


def _activities_with_stubbed_image_presence() -> list[Any]:
    return [
        _stub_ensure_target_image if _activity_name(fn) == "ensure-target-image" else fn
        for fn in discover_activities()
    ]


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


@pytest.mark.parametrize(
    ("flag", "with_image_target", "expected"),
    [
        pytest.param(None, True, True, id="unset-with-image-target"),
        pytest.param(None, False, False, id="unset-without-image-target"),
        pytest.param(False, True, False, id="explicit-false-with-image-target"),
        pytest.param(True, False, True, id="explicit-true-without-image-target"),
    ],
)
async def test_a_started_scan_records_the_derived_or_overridden_proof_flag(
    temporal_client: Client,
    tmp_path: Path,
    flag: bool | None,
    with_image_target: bool,
    expected: bool,
) -> None:
    """scan-orchestration › The run records the resolved prove boolean (True or False)."""
    repo_path = _create_small_repo(tmp_path / "repo")
    db_path = tmp_path / "quarry.db"
    app = _api_app(temporal_client, db_path)
    body: dict[str, Any] = {"repo_path": str(repo_path)}
    if with_image_target:
        body["image_target"] = _IMAGE_TARGET
    if flag is not None:
        body["proof_enabled"] = flag

    with ThreadPoolExecutor(max_workers=10) as executor:
        async with (
            Worker(
                temporal_client,
                task_queue="quarry-control",
                workflows=[RunScanWorkflow],
                activities=_activities_with_stubbed_image_presence(),
                activity_executor=executor,
            ),
            AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
        ):
            response = await client.post("/scans", json=body)

            assert response.status_code == 201
            scan_id = response.json()["scan_id"]
            handle = temporal_client.get_workflow_handle(f"quarry-scan-{scan_id}")
            try:
                scan = await _wait_for_created_scan(db_path, scan_id)
                assert scan.metadata.get("proof_enabled") is expected
            finally:
                await _cancel_and_settle(handle)
