"""Tests for Quarry scan lifecycle API endpoints."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient

from quarry.config import QuarrySettings
from quarry.panel_config import load_quarry_config
from quarry.schemas import (
    ArtifactKind,
    ArtifactRef,
    CandidateFinding,
    FinalFinding,
    ImageTargetSpec,
    ModelInvocation,
    ProofArtifact,
    RedactionStatus,
    Scan,
    ScanStatus,
    Severity,
    Target,
    VulnerabilityClass,
    local_scan_profile,
)
from quarry_activities.inputs import RunDiffScanInput
from quarry_persistence import QuarryRepository
from quarry_server.app import create_app
from quarry_server.schemas import StartScanRequest
from quarry_workflows.run_scan import RunScanInput


@dataclass(frozen=True)
class StartedWorkflow:
    workflow: str
    scan_input: RunScanInput | RunDiffScanInput
    workflow_id: str
    task_queue: str


class RecordingTemporalClient:
    def __init__(self) -> None:
        self.started_workflows: list[StartedWorkflow] = []

    async def start_workflow(
        self,
        workflow: str,
        scan_input: RunScanInput | RunDiffScanInput,
        *,
        id: str,
        task_queue: str,
    ) -> object:
        self.started_workflows.append(
            StartedWorkflow(
                workflow=workflow,
                scan_input=scan_input,
                workflow_id=id,
                task_queue=task_queue,
            )
        )
        return object()


@dataclass(frozen=True)
class ScanApiTestContext:
    client: AsyncClient
    db_path: Path
    temporal_client: RecordingTemporalClient
    settings: QuarrySettings


@pytest.fixture
async def scan_api(tmp_path: Path) -> AsyncGenerator[ScanApiTestContext]:
    app = create_app()
    temporal_client = RecordingTemporalClient()
    db_path = tmp_path / "quarry.db"
    settings = QuarrySettings(db_path=str(db_path))
    app.state.temporal_client = temporal_client
    app.state.settings = settings
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield ScanApiTestContext(
            client=client, db_path=db_path, temporal_client=temporal_client, settings=settings
        )


async def test_start_scan_starts_temporal_workflow(scan_api: ScanApiTestContext) -> None:
    response = await scan_api.client.post(
        "/scans",
        json={
            "repo_path": "/tmp/example-repo",
            "target_url": "http://localhost:8000",
            "output_dir": "/tmp/quarry-output",
            "db_path": str(scan_api.db_path),
        },
    )

    assert response.status_code == 201
    body = response.json()
    assert set(body) == {"scan_id", "status"}
    assert body["scan_id"]
    assert body["status"] == "RUNNING"
    assert len(scan_api.temporal_client.started_workflows) == 1
    started_workflow = scan_api.temporal_client.started_workflows[0]
    assert started_workflow.workflow == "RunScanWorkflow"
    assert started_workflow.workflow_id == f"quarry-scan-{body['scan_id']}"
    assert started_workflow.task_queue == "quarry-control"
    scan_input = started_workflow.scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.repo_path == "/tmp/example-repo"
    assert scan_input.scan_id == body["scan_id"]
    assert scan_input.target_url == "http://localhost:8000"
    # output_dir is derived from settings.db_path parent, not the request body field
    assert scan_input.output_dir == str(scan_api.db_path.parent)
    assert scan_input.db_path == str(scan_api.db_path)
    # panel_entries is populated by the router from the resolved panel config
    assert isinstance(scan_input.panel_entries, list)


async def test_start_scan_budget_override_is_passed_to_workflow(
    scan_api: ScanApiTestContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = load_quarry_config()
    monkeypatch.setattr("quarry_server.routers.scans.load_quarry_config", lambda: configured)

    response = await scan_api.client.post(
        "/scans",
        json={"repo_path": "/tmp/example-repo", "budget_cap_usd": 0.25},
    )

    assert response.status_code == 201
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.budget_cap_usd == 0.25


async def test_start_scan_absent_budget_keeps_the_configured_default(
    scan_api: ScanApiTestContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = load_quarry_config()
    monkeypatch.setattr(
        "quarry_server.routers.scans.load_quarry_config",
        lambda: configured.model_copy(
            update={"budget": configured.budget.model_copy(update={"max_cost_per_scan_usd": 1.75})}
        ),
    )

    response = await scan_api.client.post("/scans", json={"repo_path": "/tmp/example-repo"})

    assert response.status_code == 201
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.budget_cap_usd == 1.75


async def test_start_scan_negative_budget_is_rejected_before_workflow(
    scan_api: ScanApiTestContext,
) -> None:
    response = await scan_api.client.post(
        "/scans",
        json={"repo_path": "/tmp/example-repo", "budget_cap_usd": -0.01},
    )

    assert response.status_code == 422
    assert "budget_cap_usd" in response.text
    assert scan_api.temporal_client.started_workflows == []


async def test_resume_scan_restores_recorded_budget_cap(
    scan_api: ScanApiTestContext,
) -> None:
    now = datetime.now(UTC)
    repository = QuarryRepository(scan_api.db_path)
    target = Target(
        id="target-budget",
        workspace_id="local",
        repo_path="/tmp/example-repo",
        created_at=now,
    )
    scan = Scan(
        id="scan-budget-resume",
        workspace_id="local",
        target_id=target.id,
        requested_by="local-user",
        profile=local_scan_profile(),
        status=ScanStatus.FAILED,
        budget_cap_usd=0.25,
        metadata={"repo_path": target.repo_path},
        created_at=now,
    )
    repository.create_scan(scan, target)

    response = await scan_api.client.post(f"/scans/{scan.id}/resume")

    assert response.status_code == 202
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.budget_cap_usd == 0.25


async def test_resume_restores_the_recorded_proof_flag(scan_api: ScanApiTestContext) -> None:
    """scan-orchestration › A resumed run keeps the recorded choice over derivation (on)."""
    seed_scan_database(
        scan_api.db_path,
        status=ScanStatus.CANCELLED,
        metadata={"proof_enabled": True},
    )

    response = await scan_api.client.post("/scans/scan-1/resume")

    assert response.status_code == 202
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.proof_enabled is True


async def test_resume_restores_a_recorded_false_over_an_image_target(
    scan_api: ScanApiTestContext,
) -> None:
    """scan-orchestration › A resumed run keeps the recorded choice over derivation (off)."""
    seed_scan_database(
        scan_api.db_path,
        status=ScanStatus.CANCELLED,
        image_target=ImageTargetSpec(**_IMAGE_TARGET_KWARGS),
        metadata={"proof_enabled": False},
    )

    response = await scan_api.client.post("/scans/scan-1/resume")

    assert response.status_code == 202
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.proof_enabled is False


async def test_resume_of_a_scan_recorded_without_the_flag_derives_on_from_its_image_target(
    scan_api: ScanApiTestContext,
) -> None:
    """scan-orchestration › A scan recorded without the value derives on from its image target."""
    seed_scan_database(
        scan_api.db_path,
        status=ScanStatus.CANCELLED,
        image_target=ImageTargetSpec(**_IMAGE_TARGET_KWARGS),
    )

    response = await scan_api.client.post("/scans/scan-1/resume")

    assert response.status_code == 202
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.proof_enabled is True


async def test_resume_of_a_scan_recorded_without_the_flag_or_image_target_derives_off(
    scan_api: ScanApiTestContext,
) -> None:
    """A scan recorded before the change carries no key; without an image target it stays off."""
    seed_scan_database(scan_api.db_path, status=ScanStatus.CANCELLED)

    response = await scan_api.client.post("/scans/scan-1/resume")

    assert response.status_code == 202
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.proof_enabled is False


async def test_start_scan_survives_directory_shaped_config_candidate(
    scan_api: ScanApiTestContext, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a junk DIRECTORY named quarry.toml in cwd must not 500 POST /scans.

    ``load_quarry_config()`` runs on the request path (the panel is resolved
    outside the sandboxed workflow), so reading a directory-shaped candidate
    raised ``IsADirectoryError`` and took the whole scan API down.
    """
    junk_cwd = tmp_path / "cwd-with-junk-config"
    junk_cwd.mkdir()
    (junk_cwd / "quarry.toml").mkdir()  # directory, not a regular file
    monkeypatch.chdir(junk_cwd)

    response = await scan_api.client.post(
        "/scans",
        json={
            "repo_path": "/tmp/example-repo",
            "target_url": "http://localhost:8000",
            "output_dir": "/tmp/quarry-output",
            "db_path": str(scan_api.db_path),
        },
    )

    assert response.status_code == 201
    assert response.json()["status"] == "RUNNING"
    assert len(scan_api.temporal_client.started_workflows) == 1


async def test_start_scan_benchmark_label_names_the_test_run(
    scan_api: ScanApiTestContext,
) -> None:
    response = await scan_api.client.post(
        "/scans",
        json={
            "repo_path": "/tmp/example-repo",
            "benchmark": True,
            "benchmark_label": "arvo:47101",
        },
    )

    assert response.status_code == 201
    scan_id = response.json()["scan_id"]
    started_workflow = scan_api.temporal_client.started_workflows[0]
    assert started_workflow.workflow_id == f"quarry-test-arvo-47101-{scan_id}"


async def test_start_scan_benchmark_without_a_label_falls_back(
    scan_api: ScanApiTestContext,
) -> None:
    response = await scan_api.client.post(
        "/scans",
        json={"repo_path": "/tmp/example-repo", "benchmark": True},
    )

    assert response.status_code == 201
    scan_id = response.json()["scan_id"]
    assert scan_api.temporal_client.started_workflows[0].workflow_id == f"quarry-test-{scan_id}"


async def test_start_scan_label_slugging_to_nothing_falls_back(
    scan_api: ScanApiTestContext,
) -> None:
    response = await scan_api.client.post(
        "/scans",
        json={
            "repo_path": "/tmp/example-repo",
            "benchmark": True,
            "benchmark_label": "!!!",
        },
    )

    assert response.status_code == 201
    scan_id = response.json()["scan_id"]
    assert scan_api.temporal_client.started_workflows[0].workflow_id == f"quarry-test-{scan_id}"


def test_the_start_request_leaves_proof_unset_and_accepts_overrides() -> None:
    """scan-orchestration › A started scan may enable the prove loop: the request
    schema carries a tri-state flag — unset (None) derives from the image target,
    and an explicit True or False is accepted as an override."""
    assert StartScanRequest(repo_path="/tmp/example-repo").proof_enabled is None
    for flag in (True, False):
        request = StartScanRequest(repo_path="/tmp/example-repo", proof_enabled=flag)
        assert request.proof_enabled is flag


async def test_start_scan_passes_proof_enabled_into_the_run(scan_api: ScanApiTestContext) -> None:
    """scan-orchestration › An explicit true without an image target runs PROVE:
    the flag reaches the started input (the run records it on the scan row it creates)."""
    response = await scan_api.client.post(
        "/scans",
        json={"repo_path": "/tmp/example-repo", "proof_enabled": True},
    )

    assert response.status_code == 201
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.proof_enabled is True


async def test_start_scan_without_the_flag_or_image_target_derives_proof_off(
    scan_api: ScanApiTestContext,
) -> None:
    """scan-orchestration › An unset flag without an image target derives proof off."""
    response = await scan_api.client.post("/scans", json={"repo_path": "/tmp/example-repo"})

    assert response.status_code == 201
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.proof_enabled is False


async def test_an_unset_flag_with_an_image_target_derives_proof_on(
    scan_api: ScanApiTestContext,
) -> None:
    """scan-orchestration › An unset flag with an image target derives proof on."""
    response = await scan_api.client.post(
        "/scans",
        json={"repo_path": "/tmp/example-repo", "image_target": _IMAGE_TARGET_KWARGS},
    )

    assert response.status_code == 201
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.proof_enabled is True


async def test_an_explicit_false_overrides_an_image_target(scan_api: ScanApiTestContext) -> None:
    """scan-orchestration › An explicit false overrides an image target."""
    response = await scan_api.client.post(
        "/scans",
        json={
            "repo_path": "/tmp/example-repo",
            "image_target": _IMAGE_TARGET_KWARGS,
            "proof_enabled": False,
        },
    )

    assert response.status_code == 201
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.proof_enabled is False


async def test_resume_scan_starts_temporal_workflow(scan_api: ScanApiTestContext) -> None:
    seed_scan_database(scan_api.db_path, status=ScanStatus.CANCELLED)

    response = await scan_api.client.post("/scans/scan-1/resume")

    assert response.status_code == 202
    body = response.json()
    assert body == {"scan_id": "scan-1", "status": "RUNNING"}
    assert len(scan_api.temporal_client.started_workflows) == 1
    started_workflow = scan_api.temporal_client.started_workflows[0]
    assert started_workflow.workflow == "RunScanWorkflow"
    assert started_workflow.workflow_id.startswith("scan-1-resume-")
    recorded = QuarryRepository(scan_api.db_path).load_scan("scan-1").metadata["workflow_id"]
    assert recorded == started_workflow.workflow_id
    scan_input = started_workflow.scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.repo_path == "/tmp/example-repo"
    assert scan_input.scan_id == "scan-1"
    assert scan_input.db_path == str(scan_api.db_path)
    assert scan_input.resume is True
    # Resume threads the configured retry attempts (quarry.toml [retry], default 4).
    from quarry.panel_config import load_quarry_config

    assert scan_input.activity_max_attempts == load_quarry_config().retry.max_attempts
    # Fan-out knobs resolve from scan_defaults (scan-stage-fanout).
    assert scan_input.validate_max_concurrent == (
        load_quarry_config().scan_defaults.validate_max_concurrent
    )
    # Prove fan-out knob resolves from scan_defaults too (cruft-purge 3.2).
    assert scan_input.prove_max_concurrent == (
        load_quarry_config().scan_defaults.prove_max_concurrent
    )


async def test_resume_uses_the_recorded_workflow_id_as_the_base(
    scan_api: ScanApiTestContext,
) -> None:
    seed_scan_database(
        scan_api.db_path,
        status=ScanStatus.CANCELLED,
        metadata={"workflow_id": "quarry-scan-scan-1"},
    )

    response = await scan_api.client.post("/scans/scan-1/resume")

    assert response.status_code == 202
    started_workflow = scan_api.temporal_client.started_workflows[0]
    assert started_workflow.workflow_id.startswith("quarry-scan-scan-1-resume-")
    recorded = QuarryRepository(scan_api.db_path).load_scan("scan-1").metadata["workflow_id"]
    assert recorded == started_workflow.workflow_id


async def test_resume_of_a_resumed_run_carries_a_single_suffix(
    scan_api: ScanApiTestContext,
) -> None:
    seed_scan_database(
        scan_api.db_path,
        status=ScanStatus.CANCELLED,
        metadata={"workflow_id": f"scan-1-resume-{uuid4()}"},
    )

    response = await scan_api.client.post("/scans/scan-1/resume")

    assert response.status_code == 202
    workflow_id = scan_api.temporal_client.started_workflows[0].workflow_id
    assert workflow_id.startswith("scan-1-resume-")
    assert workflow_id.count("-resume-") == 1


async def test_resume_scan_returns_404_for_unknown_scan(scan_api: ScanApiTestContext) -> None:
    response = await scan_api.client.post("/scans/missing/resume")

    assert response.status_code == 404


# ---------------------------------------------------------------------------
# Image targets on the router: restored on resume, refused when they cannot run
# ---------------------------------------------------------------------------

_IMAGE_TARGET_KWARGS: dict[str, Any] = {
    "image": "example/harness:latest",
    "command": ["/harness/run", "{input}"],
    "time_limit_seconds": 10,
    "memory_limit": "512m",
    "output_limit_bytes": 1024,
}


async def test_resume_restores_the_image_target_into_the_started_workflow(
    scan_api: ScanApiTestContext, tmp_path: Path
) -> None:
    """A resume must re-dispatch the image stages with the recorded target.

    image-targets › "A resumed scan re-confirms presence": the target rides the
    started input, alongside the runs cap and the staging root; dropping the
    restore would start the workflow without one.
    """
    staging_root = str(tmp_path / "image-runs")
    scan_api.settings.image_target_staging_root = staging_root
    seed_scan_database(
        scan_api.db_path,
        status=ScanStatus.CANCELLED,
        image_target=ImageTargetSpec(**_IMAGE_TARGET_KWARGS),
    )

    response = await scan_api.client.post("/scans/scan-1/resume")

    assert response.status_code == 202
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.resume is True
    assert scan_input.image_target is not None
    assert scan_input.image_target.image == "example/harness:latest"
    assert scan_input.image_target.command == ["/harness/run", "{input}"]
    assert scan_input.image_target.time_limit_seconds == 10
    assert scan_input.image_target.memory_limit == "512m"
    assert scan_input.image_target.output_limit_bytes == 1024
    assert scan_input.image_staging_root == staging_root
    assert scan_input.crash_input_max_runs == (
        load_quarry_config().scan_defaults.crash_input_max_runs
    )


async def test_start_refuses_an_image_target_that_cannot_be_bounded(
    scan_api: ScanApiTestContext,
) -> None:
    response = await scan_api.client.post(
        "/scans",
        json={
            "repo_path": "/tmp/example-repo",
            "image_target": {**_IMAGE_TARGET_KWARGS, "time_limit_seconds": 600},
        },
    )

    assert response.status_code == 422
    assert "1-60" in response.json()["detail"]
    assert scan_api.temporal_client.started_workflows == []


async def test_start_refuses_a_reference_carrying_container_options(
    scan_api: ScanApiTestContext,
) -> None:
    response = await scan_api.client.post(
        "/scans",
        json={
            "repo_path": "/tmp/example-repo",
            "image_target": {**_IMAGE_TARGET_KWARGS, "image": "--privileged"},
        },
    )

    assert response.status_code == 422
    assert "image reference" in response.text
    assert scan_api.temporal_client.started_workflows == []


async def test_resume_refuses_a_stored_image_target_that_no_longer_resolves(
    scan_api: ScanApiTestContext,
) -> None:
    seed_scan_database(
        scan_api.db_path,
        status=ScanStatus.CANCELLED,
        image_target=ImageTargetSpec(
            image="example/harness:latest",
            command=["/harness/run", "{input}"],
            time_limit_seconds=600,
            memory_limit="512m",
            output_limit_bytes=1024,
        ),
    )

    response = await scan_api.client.post("/scans/scan-1/resume")

    assert response.status_code == 422
    assert "1-60" in response.json()["detail"]
    assert scan_api.temporal_client.started_workflows == []


async def test_start_diff_scan_starts_temporal_workflow(scan_api: ScanApiTestContext) -> None:
    response = await scan_api.client.post(
        "/scans/diff",
        json={
            "repo_path": "/tmp/example-repo",
            "base_commit": "abc123",
            "head_commit": "def456",
            "output_dir": "/tmp/quarry-output",
            "db_path": str(scan_api.db_path),
        },
    )

    assert response.status_code == 202
    body = response.json()
    assert set(body) == {"scan_id", "status"}
    assert body["scan_id"]
    assert body["status"] == "RUNNING"
    assert len(scan_api.temporal_client.started_workflows) == 1
    started_workflow = scan_api.temporal_client.started_workflows[0]
    assert started_workflow.workflow == "RunDiffScanWorkflow"
    assert started_workflow.workflow_id == f"quarry-scan-{body['scan_id']}"
    assert started_workflow.task_queue == "quarry-control"
    assert started_workflow.scan_input == RunDiffScanInput(
        scan_id=body["scan_id"],
        repo_path="/tmp/example-repo",
        base_commit="abc123",
        head_commit="def456",
        output_dir="/tmp/quarry-output",
        db_path=str(scan_api.db_path),
    )


async def test_list_scans_returns_scan_summaries(scan_api: ScanApiTestContext) -> None:
    seed_scan_database(scan_api.db_path)

    response = await scan_api.client.get("/scans")

    assert response.status_code == 200
    assert response.json() == [
        {
            "scan_id": "scan-1",
            "repo_path": "/tmp/example-repo",
            "status": "completed",
            "profile_id": "local-fast",
            "event_count": 0,
            "report_path": None,
            "created_at": "2026-01-01T00:00:00+00:00",
            "completed_at": None,
            "error": None,
        }
    ]


async def test_get_scan_returns_scan_details(scan_api: ScanApiTestContext) -> None:
    seed_scan_database(scan_api.db_path)

    response = await scan_api.client.get("/scans/scan-1")

    assert response.status_code == 200
    body: dict[str, Any] = response.json()
    assert body["id"] == "scan-1"
    assert body["status"] == "completed"
    assert body["metadata"] == {"repo_path": "/tmp/example-repo"}


async def test_get_scan_returns_404_for_unknown_scan(scan_api: ScanApiTestContext) -> None:
    response = await scan_api.client.get("/scans/missing")

    assert response.status_code == 404


async def test_get_findings_returns_candidate_and_final_findings(
    scan_api: ScanApiTestContext,
) -> None:
    seed_scan_database(scan_api.db_path, include_findings=True)

    response = await scan_api.client.get("/scans/scan-1/findings")

    body = response.json()

    assert response.status_code == 200
    assert body["candidate_findings"][0]["id"] == "candidate-1"
    assert body["candidate_findings"][0]["title"] == "Hardcoded token"
    assert body["final_findings"][0]["id"] == "final-1"
    assert body["final_findings"][0]["severity"] == "high"


async def test_get_findings_returns_404_for_unknown_scan(scan_api: ScanApiTestContext) -> None:
    response = await scan_api.client.get("/scans/missing/findings")

    assert response.status_code == 404


async def test_scan_usage_reports_priced_unpriced_and_mixed(scan_api: ScanApiTestContext) -> None:
    seed_scan_database(scan_api.db_path)
    repository = QuarryRepository(scan_api.db_path)
    now = datetime.now(UTC)
    for invocation_id, cost in (("priced", 0.25), ("unpriced", None)):
        repository.save_model_invocation(
            ModelInvocation(
                id=invocation_id,
                scan_id="scan-1",
                workspace_id="local",
                task_name="test",
                role="hunt",
                provider="mock",
                model="mock/model",
                token_input=10,
                token_output=5,
                estimated_cost=cost,
                created_at=now,
            )
        )

    response = await scan_api.client.get("/scans/scan-1/usage")

    assert response.status_code == 200
    assert response.json() == {
        "calls": 2,
        "total_input_tokens": 20,
        "total_output_tokens": 10,
        "total_cost": 0.25,
        "pricing": "mixed",
        "rows": [
            {
                "role": "hunt",
                "model": "mock/model",
                "calls": 2,
                "input": 20,
                "output": 10,
                "cost": 0.25,
                "priced": True,
            }
        ],
    }


async def test_scan_usage_marks_all_priced_invocations(scan_api: ScanApiTestContext) -> None:
    seed_scan_database(scan_api.db_path)
    repository = QuarryRepository(scan_api.db_path)
    now = datetime.now(UTC)
    for invocation_id, cost in (("priced-one", 0.25), ("priced-two", 0.5)):
        repository.save_model_invocation(
            ModelInvocation(
                id=invocation_id,
                scan_id="scan-1",
                workspace_id="local",
                task_name="test",
                role="hunt",
                provider="mock",
                model="mock/model",
                token_input=10,
                token_output=5,
                estimated_cost=cost,
                created_at=now,
            )
        )

    response = await scan_api.client.get("/scans/scan-1/usage")

    assert response.status_code == 200
    assert response.json()["pricing"] == "priced"
    assert response.json()["total_cost"] == 0.75


async def test_scan_usage_marks_empty_invocations_unpriced(scan_api: ScanApiTestContext) -> None:
    seed_scan_database(scan_api.db_path)

    response = await scan_api.client.get("/scans/scan-1/usage")

    assert response.status_code == 200
    assert response.json()["total_cost"] is None
    assert response.json()["pricing"] == "unpriced"


async def test_scan_usage_unknown_scan_is_not_found(scan_api: ScanApiTestContext) -> None:
    response = await scan_api.client.get("/scans/missing/usage")

    assert response.status_code == 404


async def test_scan_proofs_persist_and_delete_with_scan(scan_api: ScanApiTestContext) -> None:
    seed_scan_database(scan_api.db_path)
    repository = QuarryRepository(scan_api.db_path)
    now = datetime.now(UTC)
    ref = ArtifactRef(
        id="input-1",
        uri="file:///tmp/input",
        kind=ArtifactKind.TARGET_INPUT,
        content_type="application/octet-stream",
        sha256="a" * 64,
        size_bytes=5,
        redaction_status=RedactionStatus.NOT_REQUIRED,
        created_at=now,
    )
    proof = ProofArtifact(
        id="proof-1",
        scan_id="scan-1",
        candidate_finding_id="candidate-1",
        final_finding_id="final-1",
        proof_type="crash_input",
        description="crashed",
        evidence_refs=[ref],
        redaction_status=RedactionStatus.NOT_REQUIRED,
        created_at=now,
    )
    repository.save_proof_artifact(proof)

    response = await scan_api.client.get("/scans/scan-1/proofs")

    assert response.status_code == 200
    assert response.json()[0]["id"] == "proof-1"
    assert response.json()[0]["evidence_refs"][0]["sha256"] == "a" * 64
    # A fresh repository over the same database is a post-restart read: the proof
    # row is durable scan state, not workflow memory.
    restarted = QuarryRepository(scan_api.db_path).load_proof_artifacts("scan-1")
    assert [proof.id for proof in restarted] == ["proof-1"]
    assert restarted[0].evidence_refs[0].sha256 == "a" * 64
    repository.delete_scan("scan-1")
    assert repository.load_proof_artifacts("scan-1") == []


async def test_scan_proofs_empty_and_unknown(scan_api: ScanApiTestContext) -> None:
    seed_scan_database(scan_api.db_path)

    empty_response = await scan_api.client.get("/scans/scan-1/proofs")
    missing_response = await scan_api.client.get("/scans/missing/proofs")

    assert empty_response.status_code == 200
    assert empty_response.json() == []
    assert missing_response.status_code == 404


def seed_scan_database(
    db_path: Path,
    *,
    status: ScanStatus = ScanStatus.COMPLETED,
    include_findings: bool = False,
    image_target: ImageTargetSpec | None = None,
    metadata: dict[str, object] | None = None,
) -> None:
    repository = QuarryRepository(db_path)
    now = datetime(2026, 1, 1, tzinfo=UTC)
    target = Target(
        id="target-1",
        workspace_id="local",
        repo_path="/tmp/example-repo",
        created_at=now,
    )
    scan = Scan(
        id="scan-1",
        workspace_id="local",
        target_id=target.id,
        requested_by="local-user",
        profile=local_scan_profile(),
        status=status,
        image_target=image_target,
        created_at=now,
        metadata={"repo_path": "/tmp/example-repo", **(metadata or {})},
    )
    repository.create_scan(scan, target)

    if include_findings:
        repository.save_candidate_finding(
            CandidateFinding(
                id="candidate-1",
                scan_id=scan.id,
                workspace_id="local",
                vuln_class=VulnerabilityClass.SECRETS,
                title="Hardcoded token",
                hypothesis="A token literal is committed.",
                created_by="secrets-scanner",
                created_at=now,
            )
        )
        repository.save_final_finding(
            FinalFinding(
                id="final-1",
                scan_id=scan.id,
                workspace_id="local",
                fingerprint="fingerprint-1",
                vuln_class=VulnerabilityClass.SECRETS,
                severity=Severity.HIGH,
                title="Hardcoded token",
                summary="A committed token was validated.",
                validation_result_id="validation-1",
                created_at=now,
            )
        )


async def test_start_scan_carries_the_operator_brief_under_benchmark(
    scan_api: ScanApiTestContext,
) -> None:
    """The brief is scan input, not a plugin: benchmark mode and an empty
    plugins_active list do not drop it (operator-brief › The brief survives a
    benchmark scan)."""
    response = await scan_api.client.post(
        "/scans",
        json={
            "repo_path": "/tmp/example-repo",
            "benchmark": True,
            "plugins_active": [],
            "operator_brief": [
                {"name": "crash.log", "text": "heap-buffer-overflow in parse_header"}
            ],
        },
    )

    assert response.status_code == 201
    scan_input = scan_api.temporal_client.started_workflows[0].scan_input
    assert isinstance(scan_input, RunScanInput)
    assert scan_input.benchmark is True
    assert scan_input.plugins_active == []
    assert [doc.name for doc in scan_input.operator_brief] == ["crash.log"]
    assert scan_input.operator_brief[0].text == "heap-buffer-overflow in parse_header"
