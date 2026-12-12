"""COVERAGE stage helpers for RunScanWorkflow.

Extracted from ``run_scan.py`` (cruft-purge §5.3) as a pure move: the
coverage-ledger workflow-side operations — building + persisting the coverage
ledger over AgentTasks, the activity-payload converter, the skipped-task
records — plus their module-level persistence closure (``_persist_scan_state``
/ ``_append_workflow_event`` / ``_model_json_dict``), which run_scan.py
re-exports for back-compat.

These functions run directly inside sandboxed Temporal workflow code, so like
the rest of the workflow path they must be deterministic: ``workflow.now()`` /
``workflow.uuid4()`` only, no I/O outside ``workflow.execute_activity``.

Design reference: openspec/changes/codebase-cruft-purge/tasks.md §5.3.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from datetime import timedelta
from typing import TYPE_CHECKING, Any, cast

from pydantic import BaseModel
from temporalio import workflow
from temporalio.common import RetryPolicy

from quarry.schemas import (
    AgentTask,
    ArtifactRef,
    CandidateFinding,
    FinalFinding,
    Scan,
    VulnerabilityClass,
    WorkflowEvent,
)
from quarry_activities.inputs import (
    BuildCoverageLedgerInput,
    BuildCoverageLedgerOutput,
    PersistScanStateInput,
)

if TYPE_CHECKING:
    from quarry_workflows.run_scan import RunScanInput

# State-persistence writes keep their own fixed policy (moved from run_scan.py;
# re-exported there for back-compat).
_PERSIST_RETRY_POLICY = RetryPolicy(maximum_attempts=1)


async def _persist_scan_state(
    db_path: str,
    operation: str,
    payload: dict[str, Any],
    *,
    cancellation_type: workflow.ActivityCancellationType = (
        workflow.ActivityCancellationType.TRY_CANCEL
    ),
) -> object:
    return await workflow.execute_activity(
        "persist-scan-state",
        PersistScanStateInput(
            db_path=db_path,
            operation=operation,
            payload_json=json.dumps(payload, sort_keys=True),
        ),
        start_to_close_timeout=timedelta(minutes=1),
        retry_policy=_PERSIST_RETRY_POLICY,
        cancellation_type=cancellation_type,
    )


async def _append_workflow_event(
    db_path: str,
    scan_id: str,
    event_type: str,
    payload: dict[str, str],
) -> None:
    await _persist_scan_state(
        db_path,
        "append_event",
        {
            "event": _model_json_dict(
                WorkflowEvent(
                    id=str(workflow.uuid4()),
                    scan_id=scan_id,
                    workspace_id="local",
                    event_type=event_type,
                    payload=payload,
                    created_at=workflow.now(),
                )
            )
        },
    )


def _model_json_dict(model: BaseModel) -> dict[str, Any]:
    return model.model_dump(mode="json")


def _required_str(payload: dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str):
        msg = f"{key} must be a string"
        raise TypeError(msg)
    return value


def coverage_output_from_activity(payload: object) -> BuildCoverageLedgerOutput:
    if isinstance(payload, BuildCoverageLedgerOutput):
        return payload
    if isinstance(payload, dict):
        values = cast(dict[str, Any], payload)
        return BuildCoverageLedgerOutput(
            ledger_json=_required_str(values, "ledger_json"),
            artifact_ref_json=_required_str(values, "artifact_ref_json"),
        )
    msg = f"Unexpected coverage payload: {type(payload).__name__}"
    raise TypeError(msg)


def skipped_task_records(
    tasks: list[Any],
    candidates: list[CandidateFinding],
    finals: list[FinalFinding],
    *,
    _promoted_classes: set[VulnerabilityClass] | None = None,
    hunted_task_ids: set[str] | None = None,
) -> list[dict[str, str]]:
    """Coverage-ledger skipped rows: distinguish hunt failure from promotion failure.

    A task is only "no finding from hunt agent" when no candidate of its class
    ever existed AND its hunt round ran. When candidates existed but none made
    it to final, the honest reason is "candidate not promoted" — blaming the
    hunter hides validation and dynamic-probe defects (the 2caa3abc lesson:
    ledger said "no finding" while three high-confidence candidates sat in
    needs_proof/rejected). When the task's round never ran (a re-hunt minted at
    the loop's last edge, or a forced task persisted but not hunted), the row
    names that instead of claiming the hunt ran.

    *hunted_task_ids* is the resume-stable set of tasks whose hunt round ran;
    ``None`` keeps the pre-class-coverage behaviour for direct callers.
    """
    promoted_classes = _promoted_classes
    if promoted_classes is None:
        promoted_classes = {f.vuln_class for f in finals}
    candidate_classes = {c.vuln_class for c in candidates}
    records: list[dict[str, str]] = []
    for t in tasks:
        task_class = getattr(t, "vuln_class", None)
        if task_class is None:
            continue
        if task_class in promoted_classes:
            continue
        if task_class in candidate_classes:
            records.append(
                {
                    "task_id": str(getattr(t, "id", "")),
                    "vuln_class": task_class.value,
                    "scope": str(getattr(t, "scope", "") or ""),
                    "reason": "candidate not promoted",
                }
            )
        elif hunted_task_ids is not None and str(getattr(t, "id", "")) not in hunted_task_ids:
            records.append(
                {
                    "task_id": str(getattr(t, "id", "")),
                    "vuln_class": task_class.value,
                    "scope": str(getattr(t, "scope", "") or ""),
                    "reason": "task not hunted",
                }
            )
        else:
            records.append(
                {
                    "task_id": str(getattr(t, "id", "")),
                    "vuln_class": task_class.value,
                    "scope": str(getattr(t, "scope", "") or ""),
                    "reason": "no finding from hunt agent",
                }
            )
    return records


def class_coverage_skipped_records(
    requested_classes: Iterable[VulnerabilityClass],
    outcomes: Mapping[str, str],
) -> list[dict[str, str]]:
    """Class-level skipped rows for requested classes the floor could not cover.

    One row per requested class whose floor outcome is not ``covered`` —
    ``outcomes`` is the ``class_coverage_floor`` decision map (class value ->
    outcome token, the same vocabulary as the event). The row renders under
    ``### Skipped coverage`` with the class value in the Class column and the
    token as the reason; a covered class gets no row. A requested class that
    went unhunted always reaches zero candidates, so this per-class accounting
    is what keeps the report's "Full coverage" branch from firing while a
    requested class went unevaluated.
    """
    rows: list[dict[str, str]] = []
    for vuln_class in requested_classes:
        outcome = outcomes.get(vuln_class.value)
        if outcome is None or outcome == "covered":
            continue
        rows.append(
            {
                "scope_unit_id": "",
                "vuln_class": vuln_class.value,
                "reason": outcome,
                "recommended_next_task": f"Run a focused {vuln_class.value} hunt manually.",
            }
        )
    return rows


async def record_coverage(
    retry_policy: RetryPolicy,
    scan_input: RunScanInput,
    scan: Scan,
    agent_tasks: list[AgentTask],
    candidate_findings: list[CandidateFinding],
    final_findings: list[FinalFinding],
    artifact_root: str,
    *,
    class_coverage_outcomes: Mapping[str, str] | None = None,
    hunted_task_ids: set[str] | None = None,
) -> str:
    """Build and persist the coverage ledger over AgentTasks, returning JSON.

    *class_coverage_outcomes* is the post-loop floor's per-class decision map:
    each requested class it could not cover gets a class-level row (the reason
    token), so the report can never claim "Full coverage" while a requested
    class went unhunted. *hunted_task_ids* lets the per-task rows label a
    never-hunted task honestly instead of blaming the hunter. Both default to
    ``None``, preserving the existing behaviour for direct callers.
    """
    requested = tuple(vc.value for vc in scan.profile.vuln_classes)
    completed_classes = tuple(sorted({f.vuln_class.value for f in final_findings}))
    # Skipped rows distinguish hunt failure from promotion failure — blaming
    # the hunter for candidates that died in validation hides those defects.
    skipped = skipped_task_records(
        agent_tasks,
        candidate_findings,
        final_findings,
        hunted_task_ids=hunted_task_ids,
    )
    if class_coverage_outcomes:
        skipped = [
            *skipped,
            *class_coverage_skipped_records(scan.profile.vuln_classes, class_coverage_outcomes),
        ]
    # versioned-handoff-artifacts: stamp the ledger from durable scan metadata.
    scan_ordinal_value = scan.metadata.get("scan_ordinal")
    scan_ordinal = (
        scan_ordinal_value if isinstance(scan_ordinal_value, int) and scan_ordinal_value > 0 else 1
    )
    round_value = scan.metadata.get("coverage_round_index")
    round_index = round_value if isinstance(round_value, int) and round_value >= 0 else 0
    payload = await workflow.execute_activity(
        "build-coverage-ledger",
        BuildCoverageLedgerInput(
            scan_id=scan.id,
            workspace_id="local",
            artifact_root=artifact_root,
            requested_vuln_classes=requested,
            completed_vuln_classes=completed_classes,
            agent_tasks_total=len(agent_tasks),
            agent_tasks_scanned=len(agent_tasks),
            skipped_json=json.dumps(skipped, sort_keys=True),
            # Tier-aware cell coverage (credibility-economics): the tasks define
            # the (scope, vuln_class) cells and the findings their occupancy.
            tasks_json=json.dumps([_model_json_dict(task) for task in agent_tasks], sort_keys=True),
            findings_json=json.dumps(
                [_model_json_dict(finding) for finding in candidate_findings], sort_keys=True
            ),
            credibility_enabled=scan_input.credibility_config_json is not None,
            scan_ordinal=scan_ordinal,
            artifact_version=round_index + 1,
        ),
        start_to_close_timeout=timedelta(minutes=1),
        retry_policy=retry_policy,
    )
    output = coverage_output_from_activity(payload)
    artifact_ref = ArtifactRef.model_validate_json(output.artifact_ref_json)
    await _persist_scan_state(
        scan_input.db_path,
        "save_artifact_ref",
        {"scan_id": scan.id, "artifact_ref": _model_json_dict(artifact_ref)},
    )
    await _append_workflow_event(
        scan_input.db_path,
        scan.id,
        "coverage.recorded",
        {
            "agent_tasks_total": str(len(agent_tasks)),
            "skipped": str(len(skipped)),
        },
    )
    return output.ledger_json


# Back-compat re-export surface for ``run_scan.py``'s shim block (cruft-purge
# §5.3): the workflow module keeps importing the persistence closure under its
# pre-move private names so unmigrated callers (tests, integration callers)
# keep working. Public aliases here keep strict pyright (reportPrivateUsage)
# clean at the re-export site.
append_workflow_event = _append_workflow_event
model_json_dict = _model_json_dict
persist_scan_state = _persist_scan_state
required_str = _required_str
