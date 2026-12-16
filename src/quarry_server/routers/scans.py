"""Scan lifecycle API router."""

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import cast
from urllib.parse import urlparse
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel
from sse_starlette.sse import EventSourceResponse
from temporalio.client import Client

from quarry.config import QuarrySettings
from quarry.image_target import ImageTargetSpecError, resolve_image_target_spec
from quarry.operator_brief import OperatorBriefBoundError, enforce_operator_brief_bounds
from quarry.panel_config import (
    enforce_vendor_allowlist,
    load_quarry_config,
    resolve_integration_configs,
    resolve_panel,
)
from quarry.schemas import (
    CandidateFinding,
    FinalFinding,
    IntegrationRun,
    ModelPanelEntry,
    ProofArtifact,
    ResolvedImageTargetSpec,
    Scan,
    ScanStatus,
)
from quarry_activities.inputs import RenderReportInput, RunDiffScanInput
from quarry_activities.reporting import render_markdown_report_activity
from quarry_activities.seed import resolve_seed as _resolve_scan_seed
from quarry_persistence import QuarryRepository, ScanSummary
from quarry_server.schemas import DiffScanRequest, ScanResponse, StartScanRequest
from quarry_workflows.ids import (
    resume_workflow_id,
    scan_workflow_id,
    test_workflow_id,
    without_resume_suffix,
)
from quarry_workflows.run_scan import RunScanInput

router = APIRouter(prefix="/scans", tags=["scans"])


class ReplayResponse(BaseModel):
    scan_id: str
    report_path: str
    mode: str


@router.post("", status_code=201)
async def start_scan(request: Request, body: StartScanRequest) -> ScanResponse:
    """Start a new scan by launching the Temporal workflow."""
    temporal_client = cast(Client, request.app.state.temporal_client)
    settings = _settings_from_request(request)
    scan_id = str(uuid4())
    workflow_id = (
        test_workflow_id(scan_id, body.benchmark_label)
        if body.benchmark
        else scan_workflow_id(scan_id)
    )

    # Resolve the panel outside the workflow (sandboxed code cannot do I/O).
    # load_quarry_config reads quarry.toml from cwd or ~/.config/quarry/quarry.toml.
    quarry_config = load_quarry_config()
    # Refuse an over-bound operator brief at submission; the message names the
    # bound and its setting. Numbers are configured (operator-brief capability).
    try:
        enforce_operator_brief_bounds(
            body.operator_brief,
            max_documents=quarry_config.scan_defaults.operator_brief_max_documents,
            max_document_chars=quarry_config.scan_defaults.operator_brief_max_document_chars,
        )
    except OperatorBriefBoundError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    # Resolve the image target's bounds from scan defaults and refuse a
    # specification that cannot be bounded (image-target capability). This
    # happens before the workflow starts, so a refusal launches nothing.
    resolved_image_target: ResolvedImageTargetSpec | None = None
    if body.image_target is not None:
        try:
            resolved_image_target = resolve_image_target_spec(
                body.image_target,
                default_time_limit_seconds=(
                    quarry_config.scan_defaults.image_target_time_limit_seconds
                ),
                default_memory_limit=quarry_config.scan_defaults.image_target_memory_limit,
                default_output_limit_bytes=(
                    quarry_config.scan_defaults.image_target_output_limit_bytes
                ),
            )
        except ImageTargetSpecError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    # An unset flag derives from the validated image target: on when one is
    # named, off otherwise. An explicit True or False overrides both ways.
    proof_enabled = (
        body.proof_enabled if body.proof_enabled is not None else body.image_target is not None
    )
    resolved = resolve_panel(quarry_config, settings.panel)
    # Fail fast before launching the workflow if any panel vendor is out of scope
    # (design D6). Empty allowlist = unrestricted. This runs outside the sandboxed
    # workflow, so raising here is replay-safe.
    enforce_vendor_allowlist(resolved, quarry_config.scan_defaults.vendor_allowlist)
    panel_entries = [
        ModelPanelEntry(
            id=str(uuid4()),
            scan_id=scan_id,
            role=role,
            provider=cfg.provider.value,
            model=cfg.model,
            rate_limit_rpm=cfg.rpm,
            turn_timeout_seconds=cfg.turn_timeout_seconds,
            stream_idle_timeout_seconds=cfg.stream_idle_timeout_seconds,
            max_output_tokens=cfg.max_output_tokens,
            tiers=[t.model_dump(mode="json") for t in cfg.tiers],
            context_window_tokens=cfg.context_window_tokens,
            context_window_threshold=cfg.context_window_threshold,
        )
        for role, cfg in resolved.items()
    ]

    # Derive output_dir from the server-configured db_path so artifacts land
    # alongside the database (e.g. /data when db_path=/data/quarry.db).
    _server_data_dir = str(Path(settings.db_path).parent)
    # Derive allowed_hosts from target_url when dynamic validation is enabled.
    # The CLI flags are the sole authority (ADR-017 Layer 1); target_url presence
    # alone must never enable live traffic.
    _allowed_hosts: tuple[str, ...] = ()
    if body.dynamic_validation_enabled and body.target_url:
        _parsed = urlparse(body.target_url)
        _host = _parsed.hostname or ""
        if _host:
            _allowed_hosts = (_host, "127.0.0.1") if _host != "127.0.0.1" else ("127.0.0.1",)

    await temporal_client.start_workflow(
        "RunScanWorkflow",
        RunScanInput(
            repo_path=body.repo_path,
            repo_url=body.repo_url,
            scan_id=scan_id,
            db_path=settings.db_path,  # use server-configured path, not client default
            output_dir=_server_data_dir,
            target_url=body.target_url,
            vuln_classes=list(body.vuln_classes),
            operator_brief=list(body.operator_brief),
            image_target=resolved_image_target,
            image_staging_root=settings.image_target_staging_root,
            crash_input_max_runs=quarry_config.scan_defaults.crash_input_max_runs,
            typosquat_patterns=settings.typosquat_patterns,
            panel_entries=panel_entries,
            activity_max_attempts=quarry_config.retry.max_attempts,
            retry_initial_interval_seconds=quarry_config.retry.initial_interval_seconds,
            retry_backoff_coefficient=quarry_config.retry.backoff_coefficient,
            retry_maximum_interval_seconds=quarry_config.retry.maximum_interval_seconds,
            retry_jitter_fraction=quarry_config.retry.jitter_fraction,
            calibrate_start_to_close_seconds=(quarry_config.retry.calibrate_start_to_close_seconds),
            credibility_config_json=(
                quarry_config.credibility.model_dump_json()
                if quarry_config.credibility is not None
                else None
            ),
            budget_cap_usd=(
                body.budget_cap_usd
                if body.budget_cap_usd is not None
                else quarry_config.budget.max_cost_per_scan_usd
            ),
            hunt_max_iterations=quarry_config.scan_defaults.hunt_max_iterations,
            hunt_max_concurrent=quarry_config.scan_defaults.hunt_max_concurrent,
            validate_max_concurrent=quarry_config.scan_defaults.validate_max_concurrent,
            trace_max_concurrent=quarry_config.scan_defaults.trace_max_concurrent,
            calibrate_max_concurrent=quarry_config.scan_defaults.calibrate_max_concurrent,
            prove_max_concurrent=quarry_config.scan_defaults.prove_max_concurrent,
            dynamic_validate_max_concurrent=(
                quarry_config.scan_defaults.dynamic_validate_max_concurrent
            ),
            validate_max_iterations=quarry_config.scan_defaults.validate_max_iterations,
            gapfill_max_iterations=quarry_config.scan_defaults.gapfill_max_iterations,
            recon_max_iterations=quarry_config.scan_defaults.recon_max_iterations,
            dedup_max_iterations=quarry_config.scan_defaults.dedup_max_iterations,
            max_coverage_rounds=quarry_config.scan_defaults.max_coverage_rounds,
            forced_class_hunt_max_rounds=(quarry_config.scan_defaults.forced_class_hunt_max_rounds),
            coverage_yield_threshold=quarry_config.scan_defaults.coverage_yield_threshold,
            exploratory_injection_fraction=quarry_config.scan_defaults.exploratory_injection_fraction,
            scan_seed=_resolve_scan_seed(pinned=quarry_config.scan_defaults.seed, scan_id=scan_id),
            dynamic_validation_enabled=body.dynamic_validation_enabled,
            live_prove_enabled=body.live_prove_enabled,
            # The run records the resolved flag on the scan row it creates, and
            # the resume restores it from that record.
            proof_enabled=proof_enabled,
            allowed_hosts=_allowed_hosts,
            auth_profiles_json=body.auth_profiles_json,
            integration_configs=resolve_integration_configs(quarry_config),
            benchmark=body.benchmark,
            # A client-provided list overrides the quarry.toml default; an
            # absent field (None) keeps the toml value (backward-compatible).
            plugins_active=(
                list(body.plugins_active)
                if body.plugins_active is not None
                else quarry_config.scan_defaults.plugins_active
            ),
        ),
        id=workflow_id,
        task_queue=settings.task_queue,
    )
    return ScanResponse(scan_id=scan_id, status="RUNNING")


@router.post("/{scan_id}/resume", status_code=202)
async def resume_scan(scan_id: str, request: Request) -> ScanResponse:
    """Resume an interrupted full scan from its persisted checkpoint."""
    settings = _settings_from_request(request)
    repository = _repository_from_request(request)
    scan = _load_existing_scan(repository, scan_id)
    temporal_client = cast(Client, request.app.state.temporal_client)
    if scan.metadata.get("scan_kind") == "diff":
        raise HTTPException(status_code=409, detail="Diff scans cannot be resumed")
    if scan.status is ScanStatus.COMPLETED or scan.metadata.get("current_stage") == "COMPLETED":
        raise HTTPException(status_code=409, detail="Scan is already completed")

    repo_path = _required_metadata_str(scan, "repo_path")
    output_dir = _metadata_str(scan, "output_dir", default=".quarry") or ".quarry"
    target_url = _metadata_str(scan, "target_url", default=None)
    quarry_config = load_quarry_config()
    # Restore the image target with its recorded bounds (a resume re-confirms
    # presence before the remaining timed steps).
    resume_image_target: ResolvedImageTargetSpec | None = None
    if scan.image_target is not None:
        try:
            resume_image_target = resolve_image_target_spec(
                scan.image_target,
                default_time_limit_seconds=(
                    quarry_config.scan_defaults.image_target_time_limit_seconds
                ),
                default_memory_limit=quarry_config.scan_defaults.image_target_memory_limit,
                default_output_limit_bytes=(
                    quarry_config.scan_defaults.image_target_output_limit_bytes
                ),
            )
        except ImageTargetSpecError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    resumed_workflow_id = resume_workflow_id(
        without_resume_suffix(_current_workflow_id(scan_id, repository)),
        str(uuid4()),
    )
    await temporal_client.start_workflow(
        "RunScanWorkflow",
        RunScanInput(
            repo_path=repo_path,
            scan_id=scan_id,
            db_path=settings.db_path,
            output_dir=output_dir,
            target_url=target_url,
            resume=True,
            image_target=resume_image_target,
            image_staging_root=settings.image_target_staging_root,
            crash_input_max_runs=quarry_config.scan_defaults.crash_input_max_runs,
            typosquat_patterns=settings.typosquat_patterns,
            activity_max_attempts=quarry_config.retry.max_attempts,
            retry_initial_interval_seconds=quarry_config.retry.initial_interval_seconds,
            retry_backoff_coefficient=quarry_config.retry.backoff_coefficient,
            retry_maximum_interval_seconds=quarry_config.retry.maximum_interval_seconds,
            retry_jitter_fraction=quarry_config.retry.jitter_fraction,
            calibrate_start_to_close_seconds=(quarry_config.retry.calibrate_start_to_close_seconds),
            credibility_config_json=(
                quarry_config.credibility.model_dump_json()
                if quarry_config.credibility is not None
                else None
            ),
            # Restored the way the cost cap is: the scan's record is the truth.
            # A scan recorded before the flag existed carries no key and derives
            # from its image target by the same rule as a new start.
            proof_enabled=(
                recorded_proof
                if isinstance(recorded_proof := scan.metadata.get("proof_enabled"), bool)
                else scan.image_target is not None
            ),
            budget_cap_usd=scan.budget_cap_usd,
        ),
        id=resumed_workflow_id,
        task_queue=settings.task_queue,
    )
    repository.update_scan_metadata(scan_id, {"workflow_id": resumed_workflow_id})
    return ScanResponse(scan_id=scan_id, status="RUNNING")


@router.post("/diff", status_code=202)
async def start_diff_scan(request: Request, body: DiffScanRequest) -> ScanResponse:
    """Start a commit-to-commit diff scan by launching the Temporal workflow."""
    temporal_client = cast(Client, request.app.state.temporal_client)
    settings = _settings_from_request(request)
    scan_id = str(uuid4())
    await temporal_client.start_workflow(
        "RunDiffScanWorkflow",
        RunDiffScanInput(
            scan_id=scan_id,
            repo_path=body.repo_path,
            base_commit=body.base_commit,
            head_commit=body.head_commit,
            db_path=settings.db_path,  # use server-configured path, not client default
            output_dir=body.output_dir,
            target_url=body.target_url,
        ),
        id=scan_workflow_id(scan_id),
        task_queue=settings.task_queue,
    )
    return ScanResponse(scan_id=scan_id, status="RUNNING")


@router.get("")
async def list_scans(request: Request) -> list[ScanSummary]:
    """List scan summaries from SQLite."""
    repository = _repository_from_request(request)
    return repository.list_scan_summaries()


@router.get("/{scan_id}")
async def get_scan(scan_id: str, request: Request) -> Scan:
    """Load one scan by id from SQLite."""
    return _load_existing_scan(_repository_from_request(request), scan_id)


@router.get("/{scan_id}/status")
async def scan_status_sse(scan_id: str, request: Request) -> EventSourceResponse:
    """Stream Temporal workflow stage updates for one scan."""

    async def event_generator() -> AsyncIterator[dict[str, str]]:
        temporal_client = cast(Client, request.app.state.temporal_client)
        last_stage: str | None = None
        try:
            handle = temporal_client.get_workflow_handle(
                _current_workflow_id(scan_id, _repository_from_request(request))
            )
        except Exception:
            yield {"event": "error", "data": json.dumps({"error": "Workflow not found"})}
            return

        while True:
            if await request.is_disconnected():
                break
            try:
                stage = cast(str, await handle.query("get_stage"))
            except Exception:
                yield {"event": "error", "data": json.dumps({"error": "Workflow not found"})}
                break

            if stage != last_stage:
                yield {"event": "stage_update", "data": json.dumps({"stage": stage})}
                last_stage = stage
            if stage == "COMPLETED":
                yield {"event": "done", "data": json.dumps({"stage": "COMPLETED"})}
                break
            await asyncio.sleep(1)

    return EventSourceResponse(event_generator())


@router.post("/{scan_id}/cancel", status_code=202)
async def cancel_scan(scan_id: str, request: Request) -> dict[str, str]:
    """Request cancellation of a running scan workflow."""
    temporal_client = cast(Client, request.app.state.temporal_client)
    repository = _repository_from_request(request)
    scan = _load_existing_scan(repository, scan_id)
    if scan.status in (ScanStatus.COMPLETED, ScanStatus.CANCELLED):
        raise HTTPException(status_code=409, detail=f"Scan is already {scan.status.value}")
    handle = temporal_client.get_workflow_handle(_current_workflow_id(scan_id, repository))
    await handle.cancel()
    return {"scan_id": scan_id, "status": "CANCELLING"}


@router.post("/{scan_id}/replay", status_code=200)
async def replay_scan(scan_id: str, request: Request) -> ReplayResponse:
    """Re-render a scan's report from persisted state.

    Replay reuses the render activity over the findings and manifest already
    stored for the scan. It runs no scan stages and makes no model or tool
    calls — it only regenerates the markdown report.
    """
    repository = _repository_from_request(request)
    scan = _load_existing_scan(repository, scan_id)

    candidate_findings = repository.load_candidate_findings(scan_id)
    final_findings = repository.load_final_findings(scan_id)
    manifest = repository.load_scan_manifest(scan_id)

    output_dir = _metadata_str(scan, "output_dir", default=".quarry") or ".quarry"
    report_path = str(Path(output_dir) / "reports" / f"{scan_id}.md")
    reporting_scan = scan.model_copy(update={"status": ScanStatus.COMPLETED})

    render_input = RenderReportInput(
        scan_json=reporting_scan.model_dump_json(),
        findings_json=_model_list_json(candidate_findings),
        snapshot_json=None,
        final_findings_json=_model_list_json(final_findings),
        report_path=report_path,
        coverage_json=None,
        proof_artifacts_json=None,
        manifest_json=manifest.model_dump_json() if manifest is not None else None,
    )
    rendered = await asyncio.to_thread(render_markdown_report_activity, render_input)
    return ReplayResponse(scan_id=scan_id, report_path=rendered.report_path, mode="replay")


@router.get("/{scan_id}/findings")
async def get_findings(
    scan_id: str,
    request: Request,
) -> dict[str, list[CandidateFinding] | list[FinalFinding]]:
    """Load candidate and final findings for one scan."""
    repository = _repository_from_request(request)
    _load_existing_scan(repository, scan_id)
    return {
        "candidate_findings": repository.load_candidate_findings(scan_id),
        "final_findings": repository.load_final_findings(scan_id),
    }


@router.get("/{scan_id}/proofs")
async def get_proofs(scan_id: str, request: Request) -> list[ProofArtifact]:
    repository = _repository_from_request(request)
    _load_existing_scan(repository, scan_id)
    return repository.load_proof_artifacts(scan_id)


@router.get("/{scan_id}/usage")
async def get_usage(scan_id: str, request: Request) -> dict[str, object]:
    from quarry_activities.reporting import summarize_model_cost

    repository = _repository_from_request(request)
    _load_existing_scan(repository, scan_id)
    invocations = repository.load_model_invocations(scan_id)
    summary = summarize_model_cost(invocations)
    priced_calls = sum(1 for invocation in invocations if invocation.estimated_cost is not None)
    if not priced_calls:
        pricing = "unpriced"
    elif priced_calls == len(invocations):
        pricing = "priced"
    else:
        pricing = "mixed"
    return {**summary, "pricing": pricing}


@router.get("/{scan_id}/integrations")
async def get_integrations(scan_id: str, request: Request) -> list[IntegrationRun]:
    """Load integration runs (dry-run sink deliveries) for one scan."""
    repository = _repository_from_request(request)
    _load_existing_scan(repository, scan_id)
    return repository.load_integration_runs(scan_id)


def _model_list_json(
    items: list[CandidateFinding] | list[FinalFinding],
) -> str:
    return json.dumps([item.model_dump(mode="json") for item in items], sort_keys=True)


def _repository_from_request(request: Request) -> QuarryRepository:
    settings = _settings_from_request(request)
    return QuarryRepository(settings.db_path)


def _settings_from_request(request: Request) -> QuarrySettings:
    settings = getattr(request.app.state, "settings", None)
    if isinstance(settings, QuarrySettings):
        return settings
    return QuarrySettings()


def _load_existing_scan(repository: QuarryRepository, scan_id: str) -> Scan:
    try:
        return repository.load_scan(scan_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Scan not found") from exc


def _current_workflow_id(scan_id: str, repository: QuarryRepository) -> str:
    """The workflow id of a scan's current run.

    The recorded id is the one truth. A row with no record was created before
    workflow ids were named, so its workflow id is its scan id. A scan with no
    row yet has a computable first id.
    """
    try:
        scan = repository.load_scan(scan_id)
    except ValueError:
        return scan_workflow_id(scan_id)
    recorded = scan.metadata.get("workflow_id")
    if isinstance(recorded, str) and recorded:
        return recorded
    return scan_id


def _metadata_str(scan: Scan, key: str, *, default: str | None = None) -> str | None:
    value = scan.metadata.get(key, default)
    if value is None or isinstance(value, str):
        return value
    return str(value)


def _required_metadata_str(scan: Scan, key: str) -> str:
    value = _metadata_str(scan, key)
    if value is None:
        raise HTTPException(status_code=409, detail=f"Scan is missing {key} metadata")
    return value
