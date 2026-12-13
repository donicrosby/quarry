"""Integration tests for the ADR-022 iterative coverage loop end-to-end.

Runs the real RunScanWorkflow against real Temporal, with mocked hunt/gapfill
activities so round progression is fully controllable and deterministic:
- A hunt activity that always returns zero findings (keeps the test fast and
  keeps TRACER/AGENTIC_VALIDATE inert, since there is nothing to trace/validate).
- A gapfill activity that either always emits a fresh, never-before-seen task
  (forcing the loop to run until the round cap) or always emits nothing
  (forcing immediate convergence).

Assertions read back persisted "round.started"/"round.completed" WorkflowEvents
via QuarryRepository — these are the ADR-022 round-progress signal (task 3.5)
and the ground truth for "how many rounds actually ran".
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from temporalio import activity
from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.worker import Replayer, UnsandboxedWorkflowRunner, Worker

from quarry.schemas import AgentTask, ModelInvocation, VulnerabilityClass
from quarry_activities.coverage import build_coverage_ledger_activity
from quarry_activities.dedup import deduplicate_activity
from quarry_activities.emit_agent_tasks import emit_agent_tasks
from quarry_activities.handoff import load_handoff_artifacts, write_handoff_artifacts
from quarry_activities.inputs import ScanSecretsInput
from quarry_activities.integrations import deliver_integrations_activity
from quarry_activities.provenance import build_scan_manifest_activity
from quarry_activities.recon_orchestrator import recon_orchestrator_activity
from quarry_activities.recon_synthesis import recon_synthesis_activity
from quarry_activities.repo import create_repository_snapshot, persist_scan_state
from quarry_activities.reporting import render_markdown_report_activity
from quarry_activities.validate import validate_activity
from quarry_activities.validation import validate_secret_candidate
from quarry_persistence import QuarryRepository
from quarry_workflows import RunScanInput, RunScanWorkflow
from quarry_workflows.commit_stage import CommitStageWorkflow
from quarry_workflows.coverage_loop import class_rehunt_task_id, forced_class_hunt_task_id
from quarry_workflows.recon import ReconWorkflow

FIXTURE_REPO = Path("examples/vulnerable-fastapi").resolve()
_SKIP_REASON = "examples/vulnerable-fastapi not present"

_lock = threading.Lock()


@activity.defn(name="hunt-vuln-class")
def _empty_hunt_activity(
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
    """Always returns zero findings — keeps AGENTIC_VALIDATE/TRACER inert."""
    return []


@activity.defn(name="scan-repo-for-secrets")
def _stub_scan_repo_for_secrets(
    payload: ScanSecretsInput,
) -> list[dict[str, object]]:
    """No-op: these e2e tests exercise workflow plumbing, not sweep detection."""
    return []


@activity.defn(name="scan-repo-for-ssrf-sinks")
def _stub_scan_repo_for_ssrf_sinks(
    payload: ScanSecretsInput,
) -> list[dict[str, object]]:
    """No-op: these e2e tests exercise workflow plumbing, not sweep detection."""
    return []


@activity.defn(name="recon-subsystem")
def _passthrough_recon_subsystem(
    assignment: object,
    repo_root: str | None = None,
    scan_id: str | None = None,
    budget_spec: object = None,
    panel_json: str | None = None,
    db_path: str | None = None,
    max_iterations: int = 40,
    scan_seed: int | None = None,
    artifact_root: str | None = None,
) -> dict[str, object]:
    from quarry.schemas import SubsystemAssignment

    if isinstance(assignment, dict):
        assignment = SubsystemAssignment.model_validate(assignment)
    return {
        "name": getattr(assignment, "name", "main"),
        "root_paths": getattr(assignment, "root_paths", ["."]),
        "languages": getattr(assignment, "languages", ["python"]),
        "responsibility": "handler",
        "entry_points": [],
        "notes": "",
    }


def _make_always_new_gapfill_activity() -> Callable[..., list[dict[str, Any]]]:
    """A gapfill-coverage mock that emits one never-before-seen task per call."""
    counter = [0]

    @activity.defn(name="gapfill-coverage")
    def _always_new_gapfill_activity(
        ledger: Any,
        existing_tasks: object = None,
        vuln_classes: object = None,
        repo_path: str = "",
        budget_cap_usd: float | None = None,
        panel_json: str | None = None,
        hunter_gaps: object = None,
        db_path: str | None = None,
        existing_findings: object = None,
        max_iterations: int = 20,
        scan_seed: int | None = None,
        artifact_root: str | None = None,
        kb_root_index_key: str | None = None,
        exploratory_injection_fraction: float = 0.0,
        exploratory_gap_paths: object = None,
        operator_brief_json: str | None = None,
        replay_mode: bool = False,
        class_gaps: object = None,
    ) -> list[dict[str, Any]]:
        with _lock:
            counter[0] += 1
            n = counter[0]
        scan_id = cast(str, ledger["scan_id"] if isinstance(ledger, dict) else ledger.scan_id)
        return [
            {
                "id": f"gap-task-{n}",
                "scan_id": scan_id,
                "role": "hunt",
                "task_name": f"gapfill-{n}",
                "vuln_class": "xss",
                "scope": f"gap-{n}",
                "source": "gapfill",
                "status": "pending",
                "created_at": "2026-01-01T00:00:00+00:00",
            }
        ]

    return _always_new_gapfill_activity


@activity.defn(name="gapfill-coverage")
def _never_gapfill_activity(
    ledger: object,
    existing_tasks: object = None,
    vuln_classes: object = None,
    repo_path: str = "",
    budget_cap_usd: float | None = None,
    panel_json: str | None = None,
    hunter_gaps: object = None,
    db_path: str | None = None,
    existing_findings: object = None,
    max_iterations: int = 20,
    scan_seed: int | None = None,
    artifact_root: str | None = None,
    kb_root_index_key: str | None = None,
    exploratory_injection_fraction: float = 0.0,
    exploratory_gap_paths: object = None,
    operator_brief_json: str | None = None,
    replay_mode: bool = False,
    class_gaps: object = None,
) -> list[dict[str, object]]:
    """A gapfill-coverage mock that never emits anything (forces convergence)."""
    return []


def _build_worker(
    client: Client,
    task_queue: str,
    gapfill_activity_fn: Callable[..., Any],
    activity_executor: ThreadPoolExecutor,
    *,
    hunt_activity_fn: Callable[..., Any] | None = None,
    extra_activities: list[Any] | None = None,
) -> Worker:
    return Worker(
        client,
        task_queue=task_queue,
        workflows=[RunScanWorkflow, ReconWorkflow, CommitStageWorkflow],
        activities=[
            load_handoff_artifacts,
            write_handoff_artifacts,
            create_repository_snapshot,
            _stub_scan_repo_for_secrets,
            _stub_scan_repo_for_ssrf_sinks,
            persist_scan_state,
            recon_orchestrator_activity,
            _passthrough_recon_subsystem,
            recon_synthesis_activity,
            emit_agent_tasks,
            hunt_activity_fn or _empty_hunt_activity,
            validate_secret_candidate,
            validate_activity,
            gapfill_activity_fn,
            deduplicate_activity,
            build_coverage_ledger_activity,
            render_markdown_report_activity,
            build_scan_manifest_activity,
            deliver_integrations_activity,
            *(extra_activities or []),
        ],
        activity_executor=activity_executor,
        graceful_shutdown_timeout=timedelta(seconds=10),
        workflow_runner=UnsandboxedWorkflowRunner(),
    )


def _round_events(db_path: Path, scan_id: str, event_type: str) -> list[dict[str, str]]:
    repository = QuarryRepository(db_path)
    events = repository.load_events(scan_id)
    return [e.payload for e in events if e.event_type == event_type]


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_loop_runs_exactly_max_rounds_when_gaps_keep_appearing(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A gapfill edge that always finds a new gap must run exactly max_coverage_rounds."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-always-new"
    task_queue = "quarry-loop-always-new"

    activity_executor = ThreadPoolExecutor(max_workers=4)
    worker = _build_worker(
        temporal_client, task_queue, _make_always_new_gapfill_activity(), activity_executor
    )
    try:
        async with worker:
            result = await temporal_client.execute_workflow(
                RunScanWorkflow.run,
                RunScanInput(
                    repo_path=str(FIXTURE_REPO),
                    scan_id=scan_id,
                    db_path=str(db_path),
                    output_dir=str(output_dir),
                    vuln_classes=[VulnerabilityClass.XSS],
                    max_coverage_rounds=3,
                ),
                id=scan_id,
                task_queue=task_queue,
            )
    finally:
        activity_executor.shutdown(wait=True)

    assert result.scan_id == scan_id
    started = _round_events(db_path, scan_id, "round.started")
    completed = _round_events(db_path, scan_id, "round.completed")
    assert len(started) == 3, f"Expected exactly 3 rounds, got {len(started)}: {started}"
    assert len(completed) == 3
    assert {e["round_index"] for e in started} == {"0", "1", "2"}


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_loop_converges_early_when_no_new_tasks(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A gapfill edge that never finds a gap must halt after round 0 (convergence)."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-converge"
    task_queue = "quarry-loop-converge"

    activity_executor = ThreadPoolExecutor(max_workers=4)
    worker = _build_worker(temporal_client, task_queue, _never_gapfill_activity, activity_executor)
    try:
        async with worker:
            result = await temporal_client.execute_workflow(
                RunScanWorkflow.run,
                RunScanInput(
                    repo_path=str(FIXTURE_REPO),
                    scan_id=scan_id,
                    db_path=str(db_path),
                    output_dir=str(output_dir),
                    vuln_classes=[VulnerabilityClass.XSS],
                    max_coverage_rounds=3,
                ),
                id=scan_id,
                task_queue=task_queue,
            )
    finally:
        activity_executor.shutdown(wait=True)

    assert result.scan_id == scan_id
    started = _round_events(db_path, scan_id, "round.started")
    completed = _round_events(db_path, scan_id, "round.completed")
    assert len(started) == 1, f"Expected convergence after round 0, got {len(started)}: {started}"
    assert started[0]["round_index"] == "0"
    assert completed[0]["new_task_count"] == "0"


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_loop_halts_on_budget_exhaustion(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A zero budget cap must halt the loop after round 0 regardless of new tasks."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-budget"
    task_queue = "quarry-loop-budget"

    activity_executor = ThreadPoolExecutor(max_workers=4)
    worker = _build_worker(
        temporal_client, task_queue, _make_always_new_gapfill_activity(), activity_executor
    )
    try:
        async with worker:
            result = await temporal_client.execute_workflow(
                RunScanWorkflow.run,
                RunScanInput(
                    repo_path=str(FIXTURE_REPO),
                    scan_id=scan_id,
                    db_path=str(db_path),
                    output_dir=str(output_dir),
                    vuln_classes=[VulnerabilityClass.XSS],
                    max_coverage_rounds=5,
                    budget_cap_usd=0.0,
                ),
                id=scan_id,
                task_queue=task_queue,
            )
    finally:
        activity_executor.shutdown(wait=True)

    assert result.scan_id == scan_id
    started = _round_events(db_path, scan_id, "round.started")
    assert len(started) == 1, (
        f"Expected budget exhaustion to halt after round 0, got {len(started)}: {started}"
    )
    assert started[0]["round_index"] == "0"


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_multi_round_history_replays_deterministically(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """Feeding a completed multi-round scan's history back through Replayer must
    not raise — the bounded per-round loop (workflow.now()/workflow.uuid4() only,
    deterministic task ids from coverage_loop helpers) must produce identical
    workflow history on replay (ADR-022 §Risks: non-deterministic replay).
    """
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-replay"
    task_queue = "quarry-loop-replay"

    activity_executor = ThreadPoolExecutor(max_workers=4)
    worker = _build_worker(
        temporal_client, task_queue, _make_always_new_gapfill_activity(), activity_executor
    )
    try:
        async with worker:
            await temporal_client.execute_workflow(
                RunScanWorkflow.run,
                RunScanInput(
                    repo_path=str(FIXTURE_REPO),
                    scan_id=scan_id,
                    db_path=str(db_path),
                    output_dir=str(output_dir),
                    vuln_classes=[VulnerabilityClass.XSS],
                    max_coverage_rounds=3,
                ),
                id=scan_id,
                task_queue=task_queue,
            )
    finally:
        activity_executor.shutdown(wait=True)

    handle = temporal_client.get_workflow_handle(scan_id)
    history = await handle.fetch_history()

    replayer = Replayer(
        workflows=[RunScanWorkflow, ReconWorkflow, CommitStageWorkflow],
        workflow_runner=UnsandboxedWorkflowRunner(),
        # Replay must decode history with the same converter the run encoded it
        # with; the default converter falls back to the deprecated
        # Model.parse_obj, which is a warning (and therefore an error).
        data_converter=pydantic_data_converter,
    )
    # Raises on non-determinism; a clean return proves the multi-round history
    # replays identically.
    await replayer.replay_workflow(history, raise_on_replay_failure=True)


# ---------------------------------------------------------------------------
# Reachability-feedback edge (trace-driven) — the second ADR-022 edge
# ---------------------------------------------------------------------------


@activity.defn(name="validate-candidate-finding")
def _validated_activity(
    finding_json: object,
    repo_path: str | None = None,
    checklist: object = None,
    budget_cap_usd: float | None = None,
    panel_json: str | None = None,
    db_path: str | None = None,
    max_iterations: int = 20,
    scan_seed: int | None = None,
    artifact_root: str | None = None,
    kb_root_index_key: str | None = None,
    credibility_config_json: str | None = None,
    exploratory_injection_fraction: float = 0.0,
    exploratory_gap_paths: object = None,
) -> dict[str, object]:
    return {"verdict": "validated"}


@activity.defn(name="build-call-graph")
def _feedback_call_graph_activity(
    scan_id: str,
    repo_path: str,
    target_language: str,
) -> dict[str, object]:
    """A CallGraph whose only edge is a caller of the finding's sink file."""
    return {
        "scan_id": scan_id,
        "repos": [],
        "entry_points": [],
        "edges": [
            {
                "caller_repo": "primary",
                "caller_file": "src/handler.py",
                "caller_function": "handle",
                "callee_repo": "primary",
                "callee_file": "src/sink.py",
                "callee_function": "sink",
            }
        ],
        "index_kind": "static",
    }


@activity.defn(name="tracer-finding")
def _reachable_tracer_activity(
    finding_json: Any,
    call_graph_json: object,
    repo_path: str | None = None,
    target_language: object = None,
    call_graph_kind: object = None,
    panel_json: str | None = None,
    db_path: str | None = None,
    max_iterations: int = 10,
    scan_seed: int | None = None,
    artifact_root: str | None = None,
) -> dict[str, object]:
    """Always returns a REACHABLE verdict, so the feedback edge fires."""
    finding = cast("dict[str, Any]", finding_json) if isinstance(finding_json, dict) else {}
    return {
        "id": "trace-feedback-1",
        "scan_id": finding.get("scan_id", "loop-test-feedback"),
        "finding_id": finding.get("id", "finding-1"),
        "reachable": "reachable",
        "entry_points": [],
        "cross_repo": False,
        "trace_notes": None,
        "model_invocation_id": None,
    }


def _make_feedback_hunt_activity() -> tuple[Callable[..., list[Any]], list[dict[str, Any]]]:
    """A hunt-vuln-class mock that emits one real finding on its first call only.

    Records every task it was invoked with (source, scope, vuln_class) so the
    test can assert a source="feedback" task was actually hunted in round 1.
    """
    calls: list[dict[str, Any]] = []
    counter = [0]

    @activity.defn(name="hunt-vuln-class")
    def _feedback_hunt_activity(
        task: AgentTask,
        repo_path: str | None = None,
        max_iterations: int = 12,
        budget_cap_usd: float | None = None,
        panel_json: str | None = None,
        db_path: str | None = None,
        scan_seed: int | None = None,
        artifact_root: str | None = None,
        kb_root_index_key: str | None = None,
        operator_brief_json: str | None = None,
    ) -> list[Any]:
        with _lock:
            calls.append(
                {"source": task.source, "scope": task.scope, "vuln_class": task.vuln_class}
            )
            counter[0] += 1
            is_first_call = counter[0] == 1
        if not is_first_call:
            return []
        return [
            {
                "id": "finding-1",
                "scan_id": task.scan_id,
                "workspace_id": "ws-1",
                "vuln_class": "ssrf",
                "title": "SSRF sink",
                "hypothesis": "hypothesis",
                "affected_component": "src/sink.py:1",
                "confidence": "high",
                "severity": "high",
                "created_by": "hunt",
                "created_at": "2026-01-01T00:00:00+00:00",
            }
        ]

    return _feedback_hunt_activity, calls


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_reachable_trace_emits_feedback_task_hunted_next_round(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A REACHABLE trace on round 0's finding must emit a source="feedback" task
    that is actually hunted in round 1 (the second ADR-022 edge, end-to-end).
    """
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-feedback"
    task_queue = "quarry-loop-feedback"

    hunt_activity_fn, calls = _make_feedback_hunt_activity()
    activity_executor = ThreadPoolExecutor(max_workers=4)
    worker = Worker(
        temporal_client,
        task_queue=task_queue,
        workflows=[RunScanWorkflow, ReconWorkflow, CommitStageWorkflow],
        activities=[
            load_handoff_artifacts,
            write_handoff_artifacts,
            create_repository_snapshot,
            _stub_scan_repo_for_secrets,
            _stub_scan_repo_for_ssrf_sinks,
            persist_scan_state,
            recon_orchestrator_activity,
            _passthrough_recon_subsystem,
            recon_synthesis_activity,
            emit_agent_tasks,
            hunt_activity_fn,
            validate_secret_candidate,
            _validated_activity,
            _never_gapfill_activity,
            deduplicate_activity,
            _feedback_call_graph_activity,
            _reachable_tracer_activity,
            build_coverage_ledger_activity,
            render_markdown_report_activity,
            build_scan_manifest_activity,
            deliver_integrations_activity,
        ],
        activity_executor=activity_executor,
        graceful_shutdown_timeout=timedelta(seconds=10),
        workflow_runner=UnsandboxedWorkflowRunner(),
    )
    try:
        async with worker:
            result = await temporal_client.execute_workflow(
                RunScanWorkflow.run,
                RunScanInput(
                    repo_path=str(FIXTURE_REPO),
                    scan_id=scan_id,
                    db_path=str(db_path),
                    output_dir=str(output_dir),
                    vuln_classes=[VulnerabilityClass.SSRF],
                    max_coverage_rounds=3,
                ),
                id=scan_id,
                task_queue=task_queue,
            )
    finally:
        activity_executor.shutdown(wait=True)

    assert result.scan_id == scan_id
    feedback_calls = [c for c in calls if c["source"] == "feedback"]
    assert feedback_calls, f"Expected a source='feedback' hunt call, got: {calls}"
    assert feedback_calls[0]["scope"] == "src/handler.py"

    # The feedback edge fires after round 0's TRACER; the feedback task is
    # hunted in round 1, which then converges (round 1 finds nothing new).
    started = _round_events(db_path, scan_id, "round.started")
    assert len(started) == 2, f"Expected exactly 2 rounds, got {len(started)}: {started}"


# ── rising-bar early stop (coverage-loop-rising-bar-stop) ──────────────────


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_rising_bar_stops_on_finding_plateau(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """Gaps keep appearing, but no findings do — the yield bar halts round 0.

    The gapfill edge always emits a fresh task, so task-side convergence never
    fires and the loop would otherwise run to max_coverage_rounds. The hunters
    return nothing, so round 0's new-distinct-finding yield is 0 against a bar of
    max(1, ceil(0.15 * 0)) == 1 — below the bar, so the loop stops with
    finding_plateau after a single round.
    """
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-plateau"
    task_queue = "quarry-loop-plateau"

    activity_executor = ThreadPoolExecutor(max_workers=4)
    worker = _build_worker(
        temporal_client, task_queue, _make_always_new_gapfill_activity(), activity_executor
    )
    try:
        async with worker:
            await temporal_client.execute_workflow(
                RunScanWorkflow.run,
                RunScanInput(
                    repo_path=str(FIXTURE_REPO),
                    scan_id=scan_id,
                    db_path=str(db_path),
                    output_dir=str(output_dir),
                    vuln_classes=[VulnerabilityClass.XSS],
                    max_coverage_rounds=3,
                    coverage_yield_threshold=0.15,
                ),
                id=scan_id,
                task_queue=task_queue,
            )
    finally:
        activity_executor.shutdown(wait=True)

    started = _round_events(db_path, scan_id, "round.started")
    assert len(started) == 1, f"Expected the yield bar to stop after 1 round, got {started}"

    completed = _round_events(db_path, scan_id, "round.completed")
    assert completed[-1]["stop_reason"] == "finding_plateau"
    assert completed[-1]["new_finding_count"] == "0"


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_threshold_zero_preserves_round_cap_behaviour(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """coverage_yield_threshold=0.0 disables the rule: same run reaches the cap.

    Identical to the plateau scenario above except the rule is off, so the loop
    runs all three rounds and reports round_cap — the pre-change behaviour.
    """
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-plateau-disabled"
    task_queue = "quarry-loop-plateau-disabled"

    activity_executor = ThreadPoolExecutor(max_workers=4)
    worker = _build_worker(
        temporal_client, task_queue, _make_always_new_gapfill_activity(), activity_executor
    )
    try:
        async with worker:
            await temporal_client.execute_workflow(
                RunScanWorkflow.run,
                RunScanInput(
                    repo_path=str(FIXTURE_REPO),
                    scan_id=scan_id,
                    db_path=str(db_path),
                    output_dir=str(output_dir),
                    vuln_classes=[VulnerabilityClass.XSS],
                    max_coverage_rounds=3,
                    coverage_yield_threshold=0.0,
                ),
                id=scan_id,
                task_queue=task_queue,
            )
    finally:
        activity_executor.shutdown(wait=True)

    started = _round_events(db_path, scan_id, "round.started")
    assert len(started) == 3, f"Expected the full round cap, got {started}"

    completed = _round_events(db_path, scan_id, "round.completed")
    assert completed[-1]["stop_reason"] == "round_cap"


# ── class-coverage floor (class-coverage-floor) ─────────────────────────────


def _rehunt_payload(scan_id: str, vuln_class: str) -> dict[str, Any]:
    """The real gapfill activity's deterministic class re-hunt, as JSON."""
    return {
        "id": class_rehunt_task_id(scan_id, VulnerabilityClass(vuln_class)),
        "scan_id": scan_id,
        "role": "hunt",
        "task_name": f"class-rehunt-{vuln_class}",
        "vuln_class": vuln_class,
        "scope": ".",
        "source": "gapfill",
        "status": "pending",
        "created_at": "2026-01-01T00:00:00+00:00",
    }


def _make_class_gapfill_activity(
    recorded: list[list[str]],
) -> Callable[..., list[dict[str, Any]]]:
    """A gapfill mock mirroring the real class-gap emission.

    Emits exactly one deterministic re-hunt task per class gap it receives and
    nothing else, and records the ``class_gaps`` it was passed.
    """

    @activity.defn(name="gapfill-coverage")
    def _class_gapfill_activity(
        ledger: Any,
        existing_tasks: object = None,
        vuln_classes: object = None,
        repo_path: str = "",
        budget_cap_usd: float | None = None,
        panel_json: str | None = None,
        hunter_gaps: object = None,
        db_path: str | None = None,
        existing_findings: object = None,
        max_iterations: int = 20,
        scan_seed: int | None = None,
        artifact_root: str | None = None,
        kb_root_index_key: str | None = None,
        exploratory_injection_fraction: float = 0.0,
        exploratory_gap_paths: object = None,
        operator_brief_json: str | None = None,
        replay_mode: bool = False,
        class_gaps: object = None,
    ) -> list[dict[str, Any]]:
        gaps = [str(value) for value in cast(list[object], class_gaps or [])]
        with _lock:
            recorded.append(gaps)
        scan_id = cast(str, ledger["scan_id"] if isinstance(ledger, dict) else ledger.scan_id)
        return [_rehunt_payload(scan_id, vuln_class) for vuln_class in gaps]

    return _class_gapfill_activity


def _make_budget_burning_class_gapfill_activity(
    recorded: list[list[str]],
) -> Callable[..., list[dict[str, Any]]]:
    """Class-gap emission that ALSO records a model cost above a 1 USD cap.

    Lets a test reach the "re-hunt minted, then the round's spend crosses the
    cap" state without a real model: the gapfill edge runs under budget, the
    emitted task is persisted, and the post-round stop check reports ``budget``.
    """
    base = _make_class_gapfill_activity(recorded)

    @activity.defn(name="gapfill-coverage")
    def _budget_burning_gapfill_activity(
        ledger: Any,
        existing_tasks: object = None,
        vuln_classes: object = None,
        repo_path: str = "",
        budget_cap_usd: float | None = None,
        panel_json: str | None = None,
        hunter_gaps: object = None,
        db_path: str | None = None,
        existing_findings: object = None,
        max_iterations: int = 20,
        scan_seed: int | None = None,
        artifact_root: str | None = None,
        kb_root_index_key: str | None = None,
        exploratory_injection_fraction: float = 0.0,
        exploratory_gap_paths: object = None,
        operator_brief_json: str | None = None,
        replay_mode: bool = False,
        class_gaps: object = None,
    ) -> list[dict[str, Any]]:
        tasks = base(
            ledger,
            existing_tasks,
            vuln_classes,
            repo_path,
            budget_cap_usd,
            panel_json,
            hunter_gaps,
            db_path,
            existing_findings,
            max_iterations,
            scan_seed,
            artifact_root,
            kb_root_index_key,
            exploratory_injection_fraction,
            exploratory_gap_paths,
            operator_brief_json,
            replay_mode,
            class_gaps,
        )
        scan_id = cast(str, ledger["scan_id"] if isinstance(ledger, dict) else ledger.scan_id)
        QuarryRepository(cast(str, db_path)).save_model_invocation(
            ModelInvocation(
                id=f"inv-{scan_id}-spend",
                scan_id=scan_id,
                workspace_id="local",
                task_name="gapfill",
                role="gapfill",
                provider="mock",
                model="mock-v1",
                estimated_cost=5.0,
                created_at=datetime(2026, 1, 1, tzinfo=UTC),
            )
        )
        return tasks

    return _budget_burning_gapfill_activity


def _make_recording_hunt_activity(
    calls: list[dict[str, Any]],
) -> Callable[..., list[Any]]:
    """A hunt mock that records every (id, source, class, scope) and finds nothing."""

    @activity.defn(name="hunt-vuln-class")
    def _recording_hunt_activity(
        task: AgentTask,
        repo_path: str | None = None,
        max_iterations: int = 12,
        budget_cap_usd: float | None = None,
        panel_json: str | None = None,
        db_path: str | None = None,
        scan_seed: int | None = None,
        artifact_root: str | None = None,
        kb_root_index_key: str | None = None,
        operator_brief_json: str | None = None,
    ) -> list[Any]:
        with _lock:
            calls.append(
                {
                    "id": task.id,
                    "source": task.source,
                    "vuln_class": task.vuln_class,
                    "scope": task.scope,
                }
            )
        return []

    return _recording_hunt_activity


def _make_failing_first_forced_hunt_activity(
    calls: list[dict[str, Any]],
) -> Callable[..., list[Any]]:
    """A hunt mock whose FIRST forced-class-hunt invocation fails, later ones succeed."""
    failed_once = [False]
    base = _make_recording_hunt_activity(calls)

    @activity.defn(name="hunt-vuln-class")
    def _failing_forced_hunt_activity(
        task: AgentTask,
        repo_path: str | None = None,
        max_iterations: int = 12,
        budget_cap_usd: float | None = None,
        panel_json: str | None = None,
        db_path: str | None = None,
        scan_seed: int | None = None,
        artifact_root: str | None = None,
        kb_root_index_key: str | None = None,
        operator_brief_json: str | None = None,
    ) -> list[Any]:
        result = base(
            task,
            repo_path,
            max_iterations,
            budget_cap_usd,
            panel_json,
            db_path,
            scan_seed,
            artifact_root,
            kb_root_index_key,
        )
        with _lock:
            should_fail = task.source == "forced-class-hunt" and not failed_once[0]
            if should_fail:
                failed_once[0] = True
        if should_fail:
            raise RuntimeError("forced hunt failed")
        return result

    return _failing_forced_hunt_activity


async def _execute_scan(
    client: Client,
    *,
    db_path: Path,
    output_dir: Path,
    scan_id: str,
    task_queue: str,
    gapfill_activity_fn: Callable[..., Any],
    hunt_activity_fn: Callable[..., Any] | None = None,
    extra_activities: list[Any] | None = None,
    run_id: str | None = None,
    vuln_classes: list[VulnerabilityClass] | None = None,
    **input_overrides: Any,
) -> None:
    activity_executor = ThreadPoolExecutor(max_workers=4)
    worker = _build_worker(
        client,
        task_queue,
        gapfill_activity_fn,
        activity_executor,
        hunt_activity_fn=hunt_activity_fn,
        extra_activities=extra_activities,
    )
    try:
        async with worker:
            await client.execute_workflow(
                RunScanWorkflow.run,
                RunScanInput(
                    repo_path=str(FIXTURE_REPO),
                    scan_id=scan_id,
                    db_path=str(db_path),
                    output_dir=str(output_dir),
                    vuln_classes=vuln_classes or [VulnerabilityClass.XSS],
                    **input_overrides,
                ),
                id=run_id or scan_id,
                task_queue=task_queue,
            )
    finally:
        activity_executor.shutdown(wait=True)


def _floor_events(db_path: Path, scan_id: str) -> list[dict[str, str]]:
    return _round_events(db_path, scan_id, "class_coverage_floor")


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_zero_class_no_floor_today_characterization(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """Inverted characterization: a requested class ending at zero candidates now
    gets one forced pass, a ``class_coverage_floor`` event and a class-level row.

    The pre-change tree completed this scan with no forced task and no event
    (recorded green before the change); that run is the red-proof counterpart.
    """
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-zero-class-characterization"
    task_queue = "quarry-loop-zero-class-characterization"

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_never_gapfill_activity,
        max_coverage_rounds=1,
    )

    repository = QuarryRepository(db_path)
    tasks = repository.load_agent_tasks(scan_id)
    forced = [t for t in tasks if t.source == "forced-class-hunt"]
    assert len(forced) == 1
    assert forced[0].id == forced_class_hunt_task_id(scan_id, VulnerabilityClass.XSS)

    events = _floor_events(db_path, scan_id)
    assert len(events) == 1
    assert events[0]["vuln_class"] == "xss"
    assert events[0]["outcome"] == "forced_hunt_exhausted"

    report = (output_dir / "reports" / f"{scan_id}.md").read_text(encoding="utf-8")
    assert "forced_hunt_exhausted" in report
    assert "Full coverage: no items were skipped." not in report


# ── class-gap re-hunt end-to-end (class-neutral-gap-rehunt) ─────────────────


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_class_rehunt_hunted_next_round(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A class gap measured at round 0's gapfill edge is hunted in round 1."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-class-rehunt"
    task_queue = "quarry-loop-class-rehunt"
    recorded: list[list[str]] = []
    calls: list[dict[str, Any]] = []

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_make_class_gapfill_activity(recorded),
        hunt_activity_fn=_make_recording_hunt_activity(calls),
        max_coverage_rounds=3,
    )

    rehunt_id = class_rehunt_task_id(scan_id, VulnerabilityClass.XSS)
    assert recorded[0] == ["xss"], f"round 0 must measure the class gap, got {recorded}"
    assert [call for call in calls if call["id"] == rehunt_id], (
        f"expected the re-hunt to be hunted in round 1, calls: {calls}"
    )

    tasks = QuarryRepository(db_path).load_agent_tasks(scan_id)
    rehunt = next(task for task in tasks if task.id == rehunt_id)
    assert rehunt.source == "gapfill"
    assert rehunt.scope == "."
    assert rehunt.vuln_class is VulnerabilityClass.XSS
    assert rehunt.round_index == 1


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_class_rehunt_event_recorded(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """The gapfill edge appends one gapfill.class_rehunt event per re-hunt task."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-class-rehunt-event"
    task_queue = "quarry-loop-class-rehunt-event"
    recorded: list[list[str]] = []

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_make_class_gapfill_activity(recorded),
        max_coverage_rounds=3,
    )

    events = _round_events(db_path, scan_id, "gapfill.class_rehunt")
    assert len(events) == 1
    assert events[0]["vuln_class"] == "xss"
    assert events[0]["task_id"] == class_rehunt_task_id(scan_id, VulnerabilityClass.XSS)
    assert events[0]["gap_kind"] == "zero_candidates"


# ── post-loop floor end-to-end (class-coverage-floor) ───────────────────────


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_floor_fires_after_convergence(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A zero class at a convergence stop gets one forced round, outside the loop."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-floor-convergence"
    task_queue = "quarry-loop-floor-convergence"
    calls: list[dict[str, Any]] = []

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_never_gapfill_activity,
        hunt_activity_fn=_make_recording_hunt_activity(calls),
        max_coverage_rounds=3,
    )

    forced_id = forced_class_hunt_task_id(scan_id, VulnerabilityClass.XSS)
    tasks = QuarryRepository(db_path).load_agent_tasks(scan_id)
    forced = [task for task in tasks if task.id == forced_id]
    assert len(forced) == 1
    assert forced[0].source == "forced-class-hunt"
    assert forced[0].scope == "."
    assert forced[0].round_index == 1  # last loop round (0) + 1
    assert [call for call in calls if call["id"] == forced_id], (
        f"expected the forced task to be hunted, calls: {calls}"
    )

    events = _floor_events(db_path, scan_id)
    assert len(events) == 1
    assert events[0]["task_id"] == forced_id
    assert events[0]["outcome"] == "forced_hunt_exhausted"
    assert events[0]["candidates_after"] == "0"
    assert events[0]["forced_rounds"] == "1"

    report = (output_dir / "reports" / f"{scan_id}.md").read_text(encoding="utf-8")
    assert "### Skipped coverage" in report
    assert "forced_hunt_exhausted" in report
    assert "Full coverage: no items were skipped." not in report


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_floor_fires_at_round_cap(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """The floor runs outside max_coverage_rounds when the loop stops at the cap."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-floor-round-cap"
    task_queue = "quarry-loop-floor-round-cap"

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_make_always_new_gapfill_activity(),
        max_coverage_rounds=1,
    )

    completed = _round_events(db_path, scan_id, "round.completed")
    assert completed[-1]["stop_reason"] == "round_cap"
    forced_id = forced_class_hunt_task_id(scan_id, VulnerabilityClass.XSS)
    tasks = QuarryRepository(db_path).load_agent_tasks(scan_id)
    assert [task for task in tasks if task.id == forced_id]
    events = _floor_events(db_path, scan_id)
    assert events and events[0]["outcome"] == "forced_hunt_exhausted"


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_floor_skipped_on_budget(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A budget stop never forces: the zero class is recorded, not hunted."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-floor-budget"
    task_queue = "quarry-loop-floor-budget"

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_never_gapfill_activity,
        max_coverage_rounds=3,
        budget_cap_usd=0.0,
    )

    completed = _round_events(db_path, scan_id, "round.completed")
    assert completed[-1]["stop_reason"] == "budget"
    tasks = QuarryRepository(db_path).load_agent_tasks(scan_id)
    assert not [task for task in tasks if task.source == "forced-class-hunt"]

    events = _floor_events(db_path, scan_id)
    assert len(events) == 1
    assert events[0]["outcome"] == "forced_hunt_skipped_budget"
    assert events[0]["forced_rounds"] == "0"

    report = (output_dir / "reports" / f"{scan_id}.md").read_text(encoding="utf-8")
    assert "forced_hunt_skipped_budget" in report
    assert "Full coverage: no items were skipped." not in report


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_floor_drives_minted_unhunted_rehunt(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A re-hunt minted at the loop's last edge is driven by the forced round."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-floor-drive"
    task_queue = "quarry-loop-floor-drive"
    recorded: list[list[str]] = []
    calls: list[dict[str, Any]] = []

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_make_class_gapfill_activity(recorded),
        hunt_activity_fn=_make_recording_hunt_activity(calls),
        max_coverage_rounds=1,
    )

    rehunt_id = class_rehunt_task_id(scan_id, VulnerabilityClass.XSS)
    assert [call for call in calls if call["id"] == rehunt_id], (
        f"expected the forced round to hunt the pending re-hunt, calls: {calls}"
    )
    tasks = QuarryRepository(db_path).load_agent_tasks(scan_id)
    assert not [task for task in tasks if task.source == "forced-class-hunt"]

    events = _floor_events(db_path, scan_id)
    assert len(events) == 1
    assert events[0]["task_id"] == rehunt_id
    assert events[0]["outcome"] == "class_rehunt_exhausted"
    assert events[0]["forced_rounds"] == "1"

    report = (output_dir / "reports" / f"{scan_id}.md").read_text(encoding="utf-8")
    assert "class_rehunt_exhausted" in report
    assert "Full coverage: no items were skipped." not in report


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_floor_budget_marks_minted_rehunt_unhunted(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A budget stop with a minted-but-unhunted re-hunt keeps its honest token."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-floor-budget-rehunt"
    task_queue = "quarry-loop-floor-budget-rehunt"
    recorded: list[list[str]] = []

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_make_budget_burning_class_gapfill_activity(recorded),
        max_coverage_rounds=3,
        budget_cap_usd=1.0,
    )

    completed = _round_events(db_path, scan_id, "round.completed")
    assert completed[-1]["stop_reason"] == "budget"
    tasks = QuarryRepository(db_path).load_agent_tasks(scan_id)
    assert not [task for task in tasks if task.source == "forced-class-hunt"]

    events = _floor_events(db_path, scan_id)
    assert len(events) == 1
    assert events[0]["outcome"] == "class_rehunt_unhunted"
    assert events[0]["forced_rounds"] == "0"

    report = (output_dir / "reports" / f"{scan_id}.md").read_text(encoding="utf-8")
    assert "class_rehunt_unhunted" in report
    assert "Full coverage: no items were skipped." not in report


def _make_one_finding_hunt_activity() -> Callable[..., list[Any]]:
    """A hunt mock that returns one candidate for every task (keeps a class non-zero)."""

    @activity.defn(name="hunt-vuln-class")
    def _one_finding_hunt_activity(
        task: AgentTask,
        repo_path: str | None = None,
        max_iterations: int = 12,
        budget_cap_usd: float | None = None,
        panel_json: str | None = None,
        db_path: str | None = None,
        scan_seed: int | None = None,
        artifact_root: str | None = None,
        kb_root_index_key: str | None = None,
        operator_brief_json: str | None = None,
    ) -> list[Any]:
        if task.vuln_class is None:
            return []
        return [
            {
                "id": f"finding-{task.id}",
                "scan_id": task.scan_id,
                "workspace_id": "ws-1",
                "vuln_class": task.vuln_class.value,
                "title": "candidate",
                "hypothesis": "hypothesis",
                "affected_component": "src/app.py:1",
                "confidence": "high",
                "severity": "high",
                "created_by": "hunt",
                "created_at": "2026-01-01T00:00:00+00:00",
            }
        ]

    return _one_finding_hunt_activity


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_floor_not_fired_when_all_classes_covered(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """With every requested class carrying a candidate, the floor appends nothing."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-floor-covered"
    task_queue = "quarry-loop-floor-covered"

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_never_gapfill_activity,
        hunt_activity_fn=_make_one_finding_hunt_activity(),
        extra_activities=[_feedback_call_graph_activity, _reachable_tracer_activity],
        max_coverage_rounds=1,
    )

    tasks = QuarryRepository(db_path).load_agent_tasks(scan_id)
    assert not [task for task in tasks if task.source == "forced-class-hunt"]
    assert _floor_events(db_path, scan_id) == []


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_floor_retry_within_knob(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A failed forced hunt is retried in a second forced round, same task id."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-floor-retry"
    task_queue = "quarry-loop-floor-retry"
    calls: list[dict[str, Any]] = []

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_never_gapfill_activity,
        hunt_activity_fn=_make_failing_first_forced_hunt_activity(calls),
        max_coverage_rounds=1,
        forced_class_hunt_max_rounds=2,
    )

    forced_id = forced_class_hunt_task_id(scan_id, VulnerabilityClass.XSS)
    forced_calls = [call for call in calls if call["id"] == forced_id]
    assert len(forced_calls) == 2, f"expected one retry of the same id, calls: {calls}"

    tasks = QuarryRepository(db_path).load_agent_tasks(scan_id)
    assert len([task for task in tasks if task.id == forced_id]) == 1

    events = _floor_events(db_path, scan_id)
    assert len(events) == 1
    assert events[0]["outcome"] == "forced_hunt_exhausted"
    assert events[0]["forced_rounds"] == "2"


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_floor_resume_no_duplicate_forcing(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """Resuming past the loop never mints a second forced task for the class."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-floor-resume"
    task_queue = "quarry-loop-floor-resume"
    calls: list[dict[str, Any]] = []

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_never_gapfill_activity,
        hunt_activity_fn=_make_recording_hunt_activity(calls),
        max_coverage_rounds=1,
    )
    calls_after_first_run = len(calls)
    forced_id = forced_class_hunt_task_id(scan_id, VulnerabilityClass.XSS)

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_never_gapfill_activity,
        hunt_activity_fn=_make_recording_hunt_activity(calls),
        max_coverage_rounds=1,
        resume=True,
        run_id=f"{scan_id}-resume",
    )

    resumed_calls = calls[calls_after_first_run:]
    assert not [call for call in resumed_calls if call["id"] == forced_id], (
        f"the forced task must not be hunted again, calls: {resumed_calls}"
    )
    tasks = QuarryRepository(db_path).load_agent_tasks(scan_id)
    assert len([task for task in tasks if task.id == forced_id]) == 1

    events = _floor_events(db_path, scan_id)
    assert events[-1]["outcome"] == "forced_hunt_exhausted"
    assert events[-1]["forced_rounds"] == "0"


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_floor_post_loop_resume_does_not_redrive_rehunt(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A re-hunt hunted in a prior run is never driven again after a loop-done resume."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-floor-resume-rehunt"
    task_queue = "quarry-loop-floor-resume-rehunt"
    recorded: list[list[str]] = []
    calls: list[dict[str, Any]] = []

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_make_class_gapfill_activity(recorded),
        hunt_activity_fn=_make_recording_hunt_activity(calls),
        max_coverage_rounds=1,
    )
    calls_after_first_run = len(calls)
    rehunt_id = class_rehunt_task_id(scan_id, VulnerabilityClass.XSS)

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_make_class_gapfill_activity(recorded),
        hunt_activity_fn=_make_recording_hunt_activity(calls),
        max_coverage_rounds=1,
        resume=True,
        run_id=f"{scan_id}-resume",
    )

    resumed_calls = calls[calls_after_first_run:]
    assert not [call for call in resumed_calls if call["id"] == rehunt_id], (
        f"the re-hunt must not be driven again, calls: {resumed_calls}"
    )
    tasks = QuarryRepository(db_path).load_agent_tasks(scan_id)
    assert len([task for task in tasks if task.id == rehunt_id]) == 1

    events = _floor_events(db_path, scan_id)
    assert events[-1]["outcome"] == "class_rehunt_exhausted"
    assert events[-1]["forced_rounds"] == "0"


@pytest.mark.skipif(not FIXTURE_REPO.exists(), reason=_SKIP_REASON)
async def test_forced_round_replays_deterministically(
    temporal_client: Client,
    tmp_path: Path,
) -> None:
    """A history containing the forced round replays without non-determinism."""
    db_path = tmp_path / "quarry.db"
    output_dir = tmp_path / "output"
    scan_id = "loop-test-floor-replay"
    task_queue = "quarry-loop-floor-replay"

    await _execute_scan(
        temporal_client,
        db_path=db_path,
        output_dir=output_dir,
        scan_id=scan_id,
        task_queue=task_queue,
        gapfill_activity_fn=_never_gapfill_activity,
        max_coverage_rounds=1,
    )

    handle = temporal_client.get_workflow_handle(scan_id)
    history = await handle.fetch_history()

    replayer = Replayer(
        workflows=[RunScanWorkflow, ReconWorkflow, CommitStageWorkflow],
        workflow_runner=UnsandboxedWorkflowRunner(),
        data_converter=pydantic_data_converter,
    )
    await replayer.replay_workflow(history, raise_on_replay_failure=True)
