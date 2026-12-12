"""Coverage ledger activity tests (direct-call and artifact persistence)."""

import json
from datetime import UTC, datetime
from pathlib import Path

from quarry.schemas import (
    AgentTask,
    ArtifactKind,
    ArtifactRef,
    CoverageGap,
    CoverageLedger,
    VulnerabilityClass,
)
from quarry_activities.coverage import (
    build_coverage_ledger,
    build_coverage_ledger_activity,
    write_coverage_artifact,
)
from quarry_activities.inputs import BuildCoverageLedgerInput


def test_coverage_activity_tolerates_empty_and_unknown_vuln_class(tmp_path: Path) -> None:
    """Regression: class-neutral gapfill tasks emit vuln_class="" and must not crash."""
    skipped = [
        {"task_id": "t1", "vuln_class": "", "scope": "src/", "reason": "no finding"},
        {"task_id": "t2", "vuln_class": "not-a-class", "scope": "src/", "reason": "x"},
        {"task_id": "t3", "vuln_class": "secrets", "scope": "src/", "reason": "no finding"},
        {"task_id": "t4", "vuln_class": None, "scope": "src/", "reason": "no finding"},
    ]
    output = build_coverage_ledger_activity(
        BuildCoverageLedgerInput(
            scan_id="scan-1",
            workspace_id="local",
            artifact_root=str(tmp_path),
            requested_vuln_classes=("secrets",),
            completed_vuln_classes=("secrets",),
            agent_tasks_total=4,
            agent_tasks_scanned=4,
            skipped_json=json.dumps(skipped),
        )
    )

    ledger = CoverageLedger.model_validate_json(output.ledger_json)

    assert [g.vuln_class for g in ledger.skipped_items] == [
        None,
        None,
        VulnerabilityClass.SECRETS,
        None,
    ]


def test_build_coverage_ledger_records_requested_and_completed() -> None:
    gaps = [CoverageGap(id="g1", scan_id="scan-1", scope_unit_id="r1", reason="not probed")]
    ledger = build_coverage_ledger(
        scan_id="scan-1",
        workspace_id="local",
        requested_vuln_classes=[VulnerabilityClass.SECRETS],
        completed_vuln_classes=[VulnerabilityClass.SECRETS],
        agent_tasks_total=3,
        agent_tasks_scanned=0,
        skipped_items=gaps,
    )

    assert ledger.vuln_classes_requested == [VulnerabilityClass.SECRETS]
    assert ledger.vuln_classes_completed == [VulnerabilityClass.SECRETS]
    assert ledger.agent_tasks_total == 3
    assert ledger.agent_tasks_scanned == 0
    assert len(ledger.skipped_items) == 1
    assert ledger.skipped_items[0].scope_unit_id == "r1"


def test_write_coverage_artifact_writes_json(tmp_path: Path) -> None:
    ledger = build_coverage_ledger(
        scan_id="scan-1",
        workspace_id="local",
        requested_vuln_classes=[VulnerabilityClass.SECRETS],
        completed_vuln_classes=[],
        agent_tasks_total=0,
        agent_tasks_scanned=0,
        skipped_items=[],
    )

    ref = write_coverage_artifact(ledger, tmp_path)

    assert ref.kind is ArtifactKind.COVERAGE_LEDGER
    artifact_path = tmp_path / "scan-1" / f"coverage-{ledger.id}.json"
    assert artifact_path.exists()
    reloaded = CoverageLedger.model_validate_json(artifact_path.read_text(encoding="utf-8"))
    assert reloaded.scan_id == "scan-1"


def test_activity_builds_ledger_and_artifact(tmp_path: Path) -> None:
    skipped = [
        {
            "scope_unit_id": "r1",
            "vuln_class": None,
            "reason": "Mapped HTTP route not probed; secrets scanning is file-based.",
            "recommended_next_task": "Add route-level scanners.",
        }
    ]
    output = build_coverage_ledger_activity(
        BuildCoverageLedgerInput(
            scan_id="scan-1",
            workspace_id="local",
            artifact_root=str(tmp_path),
            requested_vuln_classes=("secrets",),
            completed_vuln_classes=("secrets",),
            agent_tasks_total=2,
            agent_tasks_scanned=0,
            skipped_json=json.dumps(skipped),
        )
    )

    ledger = CoverageLedger.model_validate_json(output.ledger_json)
    ref = ArtifactRef.model_validate_json(output.artifact_ref_json)

    assert ledger.agent_tasks_total == 2
    assert ledger.skipped_items[0].reason.startswith("Mapped HTTP route not probed")
    assert ref.kind is ArtifactKind.COVERAGE_LEDGER


# ---------------------------------------------------------------------------
# Class-coverage floor accounting (class-coverage-floor)
# ---------------------------------------------------------------------------


def _forced_task(
    vuln_class: VulnerabilityClass,
    *,
    scan_id: str = "scan-1",
    round_index: int = 1,
) -> AgentTask:
    from quarry_workflows.coverage_loop import forced_class_hunt_task_id

    return AgentTask(
        id=forced_class_hunt_task_id(scan_id, vuln_class),
        scan_id=scan_id,
        role="hunt",
        task_name=f"forced-class-hunt-{vuln_class.value}",
        vuln_class=vuln_class,
        scope=".",
        source="forced-class-hunt",
        round_index=round_index,
        status="pending",
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
    )


def test_class_level_skipped_rows_for_zero_classes() -> None:
    """One class-level row per requested class the floor could not cover."""
    from quarry_workflows.coverage_stage import class_coverage_skipped_records

    rows = class_coverage_skipped_records(
        [VulnerabilityClass.SSRF, VulnerabilityClass.SECRETS],
        {
            "ssrf": "forced_hunt_exhausted",
            "secrets": "covered",
        },
    )

    assert rows == [
        {
            "scope_unit_id": "",
            "vuln_class": "ssrf",
            "reason": "forced_hunt_exhausted",
            "recommended_next_task": "Run a focused ssrf hunt manually.",
        }
    ]


def test_never_hunted_task_row_not_no_finding() -> None:
    """A task whose round never ran is labelled honestly, not blamed on the hunter."""
    from quarry_workflows.coverage_stage import skipped_task_records

    hunted = _forced_task(VulnerabilityClass.SSRF)
    never_hunted = hunted.model_copy(update={"id": "never-hunted-task"})

    rows = skipped_task_records(
        [hunted, never_hunted],
        candidates=[],
        finals=[],
        hunted_task_ids={hunted.id},
    )

    reasons = {row["task_id"]: row["reason"] for row in rows}
    assert reasons[hunted.id] == "no finding from hunt agent"
    assert reasons[never_hunted.id] == "task not hunted"


def test_forced_source_round_trips_persistence(tmp_path: Path) -> None:
    """The forced source survives save_agent_task / load_agent_tasks unchanged."""
    from quarry_persistence import QuarryRepository

    repository = QuarryRepository(tmp_path / "quarry.db")
    task = _forced_task(VulnerabilityClass.SSRF)

    repository.save_agent_task(task)
    loaded = repository.load_agent_tasks("scan-1")

    assert len(loaded) == 1
    assert loaded[0].source == "forced-class-hunt"
    assert loaded[0].id == task.id
    assert loaded[0].round_index == task.round_index


def test_forced_source_not_gapfill_hunted() -> None:
    """compute_cell_coverage never marks a forced cell gapfill-hunted (or terminal)."""
    from quarry_activities.coverage import compute_cell_coverage

    cells = compute_cell_coverage(
        [_forced_task(VulnerabilityClass.SSRF)],
        [],
        credibility_enabled=True,
    )

    assert len(cells) == 1
    assert cells[0].scope == "."
    assert cells[0].covered is False
    assert cells[0].terminal_uncovered is False
