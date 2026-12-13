"""Integration tests for named workflow ids and current-run resolution.

The server starts scans under ids that say what a run is, records the current
run's workflow id on the scan row, and the status/cancel endpoints resolve the
current run through that record. A scan recorded before the change (no record,
bare-UUID workflow id) is still addressed by its scan id.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from temporalio import activity
from temporalio.client import Client, WorkflowExecutionStatus
from temporalio.exceptions import CancelledError
from temporalio.worker import Worker

from quarry.config import QuarrySettings
from quarry.schemas import Scan, ScanStatus, Target, local_scan_profile
from quarry_activities.registry import discover_activities
from quarry_client.client import QuarryClient
from quarry_persistence import QuarryRepository
from quarry_server.app import create_app
from quarry_workflows import RunScanInput, RunScanWorkflow

SLOW_ACTIVITY_NAMES = {"hunt-vuln-class", "recon-subsystem"}


def _api_app(temporal_client: Client, db_path: Path) -> FastAPI:
    app = create_app(no_worker=True)
    app.state.temporal_client = temporal_client
    app.state.settings = QuarrySettings(db_path=str(db_path))
    return app


def _create_small_repo(repo_path: Path) -> Path:
    repo_path.mkdir()
    (repo_path / "app.py").write_text(
        'ADMIN_API_KEY = "real-secret-value"\n',
        encoding="utf-8",
    )
    return repo_path


def _create_two_commit_repo(repo_path: Path) -> tuple[str, str]:
    repo_path.mkdir()
    _run_git(repo_path, "init")
    _run_git(repo_path, "config", "user.email", "quarry@example.test")
    _run_git(repo_path, "config", "user.name", "Quarry Test")
    (repo_path / "app.py").write_text("def handler():\n    return 'ok'\n", encoding="utf-8")
    _run_git(repo_path, "add", ".")
    _run_git(repo_path, "commit", "-m", "base")
    base_commit = _run_git(repo_path, "rev-parse", "HEAD")
    (repo_path / "app.py").write_text(
        'def handler():\n    NEW_API_KEY = "new-secret-value"\n    return NEW_API_KEY\n',
        encoding="utf-8",
    )
    _run_git(repo_path, "add", "app.py")
    _run_git(repo_path, "commit", "-m", "head")
    head_commit = _run_git(repo_path, "rev-parse", "HEAD")
    return base_commit, head_commit


def _run_git(repo_path: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=repo_path,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _seed_scan(
    db_path: Path,
    scan_id: str,
    repo_path: Path,
    output_dir: Path,
    *,
    status: ScanStatus = ScanStatus.CANCELLED,
    metadata: dict[str, object] | None = None,
) -> None:
    repository = QuarryRepository(db_path)
    now = datetime(2026, 1, 1, tzinfo=UTC)
    target = Target(
        id=f"target-{scan_id}",
        workspace_id="local",
        repo_path=str(repo_path),
        created_at=now,
    )
    scan = Scan(
        id=scan_id,
        workspace_id="local",
        target_id=target.id,
        requested_by="local-user",
        profile=local_scan_profile(),
        status=status,
        created_at=now,
        metadata={
            "repo_path": str(repo_path),
            "output_dir": str(output_dir),
            "current_stage": "SNAPSHOT",
            **(metadata or {}),
        },
    )
    repository.create_scan(scan, target)


def _load_scan(db_path: Path, scan_id: str) -> Scan | None:
    try:
        return QuarryRepository(db_path).load_scan(scan_id)
    except ValueError:
        return None


def _recorded_workflow_id(db_path: Path, scan_id: str) -> str | None:
    scan = _load_scan(db_path, scan_id)
    if scan is None:
        return None
    value = scan.metadata.get("workflow_id")
    return value if isinstance(value, str) and value else None


async def _wait_for_recorded_workflow_id(
    db_path: Path, scan_id: str, *, timeout_seconds: float = 60.0
) -> str:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        recorded = _recorded_workflow_id(db_path, scan_id)
        if recorded is not None:
            return recorded
        await asyncio.sleep(0.05)
    pytest.fail(f"scan {scan_id} never recorded a workflow id")


async def _wait_for_scan_status(
    db_path: Path, scan_id: str, status: ScanStatus, *, timeout_seconds: float = 60.0
) -> Scan:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        scan = _load_scan(db_path, scan_id)
        if scan is not None and scan.status is status:
            return scan
        await asyncio.sleep(0.05)
    pytest.fail(f"scan {scan_id} never reached {status}")


def _stage_updates(body: str) -> list[str]:
    stages: list[str] = []
    for block in body.split("\r\n\r\n"):
        event: str | None = None
        data: str | None = None
        for line in block.splitlines():
            if line.startswith("event:"):
                event = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data = line.split(":", 1)[1].strip()
        if event == "stage_update" and data is not None:
            stages.append(str(json.loads(data)["stage"]))
    return stages


async def _wait_for_stage(
    handle: Any, expected: set[str], *, timeout_seconds: float = 120.0
) -> str:
    deadline = time.monotonic() + timeout_seconds
    last_stage = ""
    while time.monotonic() < deadline:
        last_stage = str(await handle.query("get_stage"))
        if last_stage in expected:
            return last_stage
        if last_stage in {"COMPLETED", "FAILED", "CANCELLED"}:
            pytest.fail(f"workflow reached {last_stage} before stage {sorted(expected)}")
        await asyncio.sleep(0.05)
    pytest.fail(f"workflow never reached stage {sorted(expected)}; last stage {last_stage}")


async def _cancel_and_settle(handle: Any) -> None:
    with suppress(Exception):
        await handle.cancel()
    with suppress(Exception):
        await asyncio.wait_for(handle.result(), timeout=60)


async def test_full_scan_start_names_its_workflow(
    temporal_client: Client,
    temporal_worker: Worker,
    tmp_path: Path,
) -> None:
    """scan-orchestration › Workflow ids say what a run is: POST /scans."""
    repo_path = _create_small_repo(tmp_path / "repo")
    db_path = tmp_path / "quarry.db"
    app = _api_app(temporal_client, db_path)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/scans", json={"repo_path": str(repo_path)})
        assert response.status_code == 201
        scan_id = response.json()["scan_id"]
        handle = temporal_client.get_workflow_handle(f"quarry-scan-{scan_id}")
        description = await handle.describe()
        assert description.id == f"quarry-scan-{scan_id}"
        recorded = await _wait_for_recorded_workflow_id(db_path, scan_id)
        assert recorded == f"quarry-scan-{scan_id}"
        await _cancel_and_settle(handle)


async def test_diff_scan_start_names_its_workflow(
    temporal_client: Client,
    temporal_worker: Worker,
    tmp_path: Path,
) -> None:
    repo_path = tmp_path / "repo"
    base_commit, head_commit = _create_two_commit_repo(repo_path)
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    app = _api_app(temporal_client, db_path)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/scans/diff",
            json={
                "repo_path": str(repo_path),
                "base_commit": base_commit,
                "head_commit": head_commit,
                "output_dir": str(output_dir),
            },
        )
        assert response.status_code == 202
        scan_id = response.json()["scan_id"]
        handle = temporal_client.get_workflow_handle(f"quarry-scan-{scan_id}")
        await handle.result()
        assert (await handle.describe()).id == f"quarry-scan-{scan_id}"
        recorded = _recorded_workflow_id(db_path, scan_id)
        assert recorded == f"quarry-scan-{scan_id}"


async def test_benchmark_start_carries_its_label(
    temporal_client: Client,
    temporal_worker: Worker,
    tmp_path: Path,
) -> None:
    """benchmarking-and-evaluation › Benchmark runs carry their task label."""
    repo_path = _create_small_repo(tmp_path / "repo")
    db_path = tmp_path / "quarry.db"
    app = _api_app(temporal_client, db_path)
    labeled_handle: Any | None = None
    unlabeled_handle: Any | None = None
    try:
        async with QuarryClient(base_url="http://test", transport=ASGITransport(app=app)) as client:
            labeled = await client.start_scan(
                repo_path=str(repo_path),
                benchmark=True,
                benchmark_label="arvo:47101",
            )
            labeled_id = labeled["scan_id"]
            labeled_handle = temporal_client.get_workflow_handle(
                f"quarry-test-arvo-47101-{labeled_id}"
            )
            assert (await labeled_handle.describe()).id == f"quarry-test-arvo-47101-{labeled_id}"
            assert (
                await _wait_for_recorded_workflow_id(db_path, labeled_id)
                == f"quarry-test-arvo-47101-{labeled_id}"
            )

            unlabeled = await client.start_scan(repo_path=str(repo_path), benchmark=True)
            unlabeled_id = unlabeled["scan_id"]
            unlabeled_handle = temporal_client.get_workflow_handle(f"quarry-test-{unlabeled_id}")
            assert (await unlabeled_handle.describe()).id == f"quarry-test-{unlabeled_id}"
            assert (
                await _wait_for_recorded_workflow_id(db_path, unlabeled_id)
                == f"quarry-test-{unlabeled_id}"
            )
    finally:
        if labeled_handle is not None:
            await _cancel_and_settle(labeled_handle)
        if unlabeled_handle is not None:
            await _cancel_and_settle(unlabeled_handle)


async def test_resume_status_reports_the_resumed_run(
    temporal_client: Client,
    temporal_worker: Worker,
    tmp_path: Path,
) -> None:
    """The resume the change fixes: the status stream reports the resumed run."""
    repo_path = _create_small_repo(tmp_path / "repo")
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = str(uuid4())
    _seed_scan(db_path, scan_id, repo_path, output_dir)
    app = _api_app(temporal_client, db_path)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(f"/scans/{scan_id}/resume")
        assert response.status_code == 202
        recorded = await _wait_for_recorded_workflow_id(db_path, scan_id)
        assert recorded.startswith(f"{scan_id}-resume-")
        assert recorded.count("-resume-") == 1
        status_request = asyncio.create_task(client.get(f"/scans/{scan_id}/status"))
        await _wait_for_scan_status(db_path, scan_id, ScanStatus.COMPLETED)
        stream = await asyncio.wait_for(status_request, timeout=120)
        assert stream.status_code == 200
        assert "event: error" not in stream.text
        stages = _stage_updates(stream.text)
        assert stages, "the status stream must report the resumed run's stages"
        assert stages[-1] == "COMPLETED"
        resumed_handle = temporal_client.get_workflow_handle(recorded)
        assert (await resumed_handle.describe()).id == recorded


def _activity_name(fn: object) -> str:
    definition = getattr(fn, "__temporal_activity_definition", None)
    return str(getattr(definition, "name", None) or getattr(fn, "__name__", ""))


def _slow_activity_list() -> list[Any]:
    """Every registered activity, with the two slowholders swapped in by name."""
    activities = [
        fn for fn in discover_activities() if _activity_name(fn) not in SLOW_ACTIVITY_NAMES
    ]
    activities.extend([_slow_recon_subsystem, _slow_hunt])
    return activities


async def test_resume_cancel_reaches_the_resumed_run(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    repo_path = _create_small_repo(tmp_path / "repo")
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = str(uuid4())
    _seed_scan(db_path, scan_id, repo_path, output_dir, status=ScanStatus.CANCELLED)
    app = _api_app(temporal_client, db_path)
    executor = ThreadPoolExecutor(max_workers=10)
    worker = Worker(
        temporal_client,
        task_queue="quarry-control",
        workflows=[RunScanWorkflow],
        activities=_slow_activity_list(),
        activity_executor=executor,
        graceful_shutdown_timeout=timedelta(seconds=5),
    )
    try:
        async with (
            worker,
            AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
        ):
            response = await client.post(f"/scans/{scan_id}/resume")
            assert response.status_code == 202
            recorded = await _wait_for_recorded_workflow_id(db_path, scan_id)
            assert recorded.startswith(f"{scan_id}-resume-")
            resumed_handle = temporal_client.get_workflow_handle(recorded)
            # Cancel while a slow activity holds the HUNT stage, so the cancel
            # lands on a run that is genuinely mid-work (not mid-activation).
            await _wait_for_stage(resumed_handle, {"HUNT"})
            cancel = await client.post(f"/scans/{scan_id}/cancel")
            assert cancel.status_code == 202
            await _wait_for_scan_status(db_path, scan_id, ScanStatus.CANCELLED)
            description = await resumed_handle.describe()
            assert description.status == WorkflowExecutionStatus.CANCELED
    finally:
        executor.shutdown(wait=True)


async def test_old_scan_status_addresses_the_scan_id(
    temporal_client: Client,
    temporal_worker: Worker,
    tmp_path: Path,
) -> None:
    """A scan recorded before the change (no record) keeps working."""
    repo_path = _create_small_repo(tmp_path / "repo")
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = str(uuid4())
    _seed_scan(db_path, scan_id, repo_path, output_dir)
    app = _api_app(temporal_client, db_path)

    handle = await temporal_client.start_workflow(
        RunScanWorkflow.run,
        RunScanInput(
            repo_path=str(repo_path),
            scan_id=scan_id,
            db_path=str(db_path),
            output_dir=str(output_dir),
        ),
        id=scan_id,
        task_queue="quarry-control",
    )
    await handle.result()
    assert _recorded_workflow_id(db_path, scan_id) is None

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get(f"/scans/{scan_id}/status")

    assert response.status_code == 200
    assert "event: error" not in response.text
    assert _stage_updates(response.text)[-1] == "COMPLETED"


async def test_old_scan_cancel_addresses_the_scan_id(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    repo_path = _create_small_repo(tmp_path / "repo")
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = str(uuid4())
    _seed_scan(db_path, scan_id, repo_path, output_dir, status=ScanStatus.CANCELLED)
    app = _api_app(temporal_client, db_path)
    executor = ThreadPoolExecutor(max_workers=10)
    worker = Worker(
        temporal_client,
        task_queue="quarry-control",
        workflows=[RunScanWorkflow],
        activities=_slow_activity_list(),
        activity_executor=executor,
        graceful_shutdown_timeout=timedelta(seconds=5),
    )
    try:
        async with (
            worker,
            AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
        ):
            handle = await temporal_client.start_workflow(
                RunScanWorkflow.run,
                RunScanInput(
                    repo_path=str(repo_path),
                    scan_id=scan_id,
                    db_path=str(db_path),
                    output_dir=str(output_dir),
                ),
                id=scan_id,
                task_queue="quarry-control",
            )
            await _wait_for_scan_status(db_path, scan_id, ScanStatus.RUNNING)
            # Cancel while a slow activity holds the HUNT stage, so the cancel
            # lands on a run that is genuinely mid-work (not mid-activation).
            await _wait_for_stage(handle, {"HUNT"})
            response = await client.post(f"/scans/{scan_id}/cancel")
            assert response.status_code == 202
            await _wait_for_scan_status(db_path, scan_id, ScanStatus.CANCELLED)
            assert (await handle.describe()).status == WorkflowExecutionStatus.CANCELED
    finally:
        executor.shutdown(wait=True)


async def test_direct_start_derives_the_scan_id_from_a_prefixed_workflow_id(
    temporal_client: Client,
    temporal_worker: Worker,
    tmp_path: Path,
) -> None:
    repo_path = _create_small_repo(tmp_path / "repo")
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = str(uuid4())

    handle = await temporal_client.start_workflow(
        RunScanWorkflow.run,
        RunScanInput(
            repo_path=str(repo_path),
            db_path=str(db_path),
            output_dir=str(output_dir),
        ),
        id=f"quarry-scan-{scan_id}",
        task_queue="quarry-control",
    )
    result = await handle.result()

    assert result.scan_id == scan_id
    repository = QuarryRepository(db_path)
    assert repository.load_scan(scan_id).id == scan_id
    with pytest.raises(ValueError):
        repository.load_scan(f"quarry-scan-{scan_id}")


@activity.defn(name="recon-subsystem")
def _slow_recon_subsystem(
    assignment: object,
    repo_root: object = None,
    scan_id: str | None = None,
    budget_spec: object = None,
    panel_json: str | None = None,
    db_path: str | None = None,
    max_iterations: int = 40,
    scan_seed: int | None = None,
    artifact_root: str | None = None,
    replay_mode: bool = False,
) -> dict[str, object]:
    from quarry.schemas import SubsystemAssignment

    if isinstance(assignment, dict):
        assignment = SubsystemAssignment.model_validate(assignment)
    for index in range(500):
        with suppress(RuntimeError):
            activity.heartbeat(f"Slow recon subsystem {index}")
        if _activity_cancel_requested():
            raise CancelledError("Recon cancelled")
        time.sleep(0.01)
    return {
        "name": getattr(assignment, "name", "main"),
        "root_paths": getattr(assignment, "root_paths", ["."]),
        "languages": getattr(assignment, "languages", ["python"]),
        "responsibility": "handler",
        "entry_points": [],
        "notes": "",
    }


@activity.defn(name="hunt-vuln-class")
def _slow_hunt(
    task: object,
    repo_path: str | None = None,
    max_iterations: int = 12,
    budget_cap_usd: float | None = None,
    panel_json: str | None = None,
    db_path: str | None = None,
    scan_seed: int | None = None,
    artifact_root: str | None = None,
    kb_root_index_key: str | None = None,
    operator_brief_json: str | None = None,
) -> list[object]:
    for index in range(3_000):
        with suppress(RuntimeError):
            activity.heartbeat(f"Slow hunt {index}")
        if _activity_cancel_requested():
            raise CancelledError("Hunt cancelled")
        time.sleep(0.01)
    return []


def _activity_cancel_requested() -> bool:
    with suppress(RuntimeError):
        return activity.is_cancelled()
    return False
