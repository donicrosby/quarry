"""Integration tests for the PROVE stage in run_scan.py (Phase 6).

Written RED first — these fail until:
- COMPLETED_STAGE_ORDER has PROVE=6 (GAPFILL renumbered to 7+)
- RunScanInput has proof_enabled: bool = False
- build_proof_artifact helper is added to run_scan.py
- The PROVE stage block is inserted after AGENTIC_VALIDATE

The artifact/response builders are pure-function; TestProveStageDefaults drives
the real RunScanWorkflow over the Temporal test server to pin the prove default.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

from temporalio import activity
from temporalio.client import Client
from temporalio.worker import Worker

from quarry.schemas import (
    CandidateFinding,
    Confidence,
    FindingStatus,
    ProofArtifact,
    RedactionStatus,
    ResolvedImageTargetSpec,
    SandboxExecCapture,
    Scan,
    ScanStatus,
    Severity,
    VulnerabilityClass,
)
from quarry_activities.inputs import (
    CheckStagingVisibilityInput,
    EnsureTargetImageInput,
    EnsureTargetImageResult,
    TargetInputRunInput,
)
from quarry_activities.registry import discover_activities
from quarry_persistence import QuarryRepository
from quarry_workflows.crash_input_stage import NO_IMAGE_TARGET_REASON
from quarry_workflows.run_scan import RunScanInput, RunScanResult, RunScanWorkflow

_NOW = datetime(2026, 6, 12, tzinfo=UTC)


def _make_candidate(
    id: str = "cf-prove-stage-1",
    scan_id: str = "scan-prove-stage",
) -> CandidateFinding:
    return CandidateFinding(
        id=id,
        scan_id=scan_id,
        workspace_id="ws-1",
        vuln_class=VulnerabilityClass.COMMAND_INJECTION,
        title="Command injection via subprocess",
        hypothesis="unsanitized input to subprocess with shell=True",
        affected_component="src/runner.py",
        confidence=Confidence.HIGH,
        severity=Severity.HIGH,
        created_by="hunter",
        created_at=_NOW,
    )


def _make_sandbox_capture(
    exit_code: int = 0,
    stdout_ref: str = "art-stdout-001",
    stderr_ref: str = "art-stderr-001",
    scrubber_hits: int = 0,
    timed_out: bool = False,
) -> SandboxExecCapture:
    return SandboxExecCapture(
        exit_code=exit_code,
        stdout_artifact_ref=stdout_ref,
        stderr_artifact_ref=stderr_ref,
        elapsed_ms=250,
        scrubber_hits=scrubber_hits,
        redaction_status=RedactionStatus.REDACTED
        if scrubber_hits
        else RedactionStatus.NOT_REQUIRED,
        timed_out=timed_out,
    )


# ---------------------------------------------------------------------------
# Stage order invariants
# ---------------------------------------------------------------------------


class TestProveConstants:
    def test_prove_max_attempts_is_three(self) -> None:
        from quarry_workflows.run_scan import PROVE_MAX_ATTEMPTS

        assert PROVE_MAX_ATTEMPTS == 3


class TestProveStageOrder:
    def test_prove_in_completed_stage_order(self) -> None:
        from quarry_workflows.run_scan import COMPLETED_STAGE_ORDER

        assert "PROVE" in COMPLETED_STAGE_ORDER

    def test_prove_inserted_after_dedup(self) -> None:
        from quarry_workflows.run_scan import COMPLETED_STAGE_ORDER

        assert COMPLETED_STAGE_ORDER["PROVE"] == COMPLETED_STAGE_ORDER["DEDUP"] + 1

    def test_prove_before_coverage(self) -> None:
        from quarry_workflows.run_scan import COMPLETED_STAGE_ORDER

        assert COMPLETED_STAGE_ORDER["PROVE"] < COMPLETED_STAGE_ORDER["COVERAGE"]

    def test_stage_order_is_strictly_monotonic(self) -> None:
        from quarry_workflows.run_scan import COMPLETED_STAGE_ORDER

        values = list(COMPLETED_STAGE_ORDER.values())
        assert values == sorted(values), "Stage order must be strictly monotonic"
        assert len(values) == len(set(values)), "Stage order values must be unique"


class TestRunScanInputProofEnabled:
    def test_proof_enabled_defaults_to_false(self) -> None:
        from quarry_workflows.run_scan import RunScanInput

        inp = RunScanInput(repo_path="/tmp/repo", scan_id="s1")
        assert inp.proof_enabled is False

    def test_proof_enabled_can_be_set_true(self) -> None:
        from quarry_workflows.run_scan import RunScanInput

        inp = RunScanInput(repo_path="/tmp/repo", scan_id="s1", proof_enabled=True)
        assert inp.proof_enabled is True


# ---------------------------------------------------------------------------
# build_proof_artifact helper
# ---------------------------------------------------------------------------


class TestBuildProofArtifact:
    def test_returns_proof_artifact(self) -> None:
        from quarry_workflows.run_scan import build_proof_artifact

        candidate = _make_candidate()
        capture = _make_sandbox_capture()
        result = build_proof_artifact(candidate, capture, "cli_exec", "scan-1", _NOW)

        assert isinstance(result, ProofArtifact)

    def test_proof_type_set_correctly(self) -> None:
        from quarry_workflows.run_scan import build_proof_artifact

        candidate = _make_candidate()
        capture = _make_sandbox_capture()
        result = build_proof_artifact(candidate, capture, "cli_exec", "scan-1", _NOW)

        assert result.proof_type == "cli_exec"

    def test_candidate_finding_id_linked(self) -> None:
        from quarry_workflows.run_scan import build_proof_artifact

        candidate = _make_candidate(id="cf-specific-1")
        capture = _make_sandbox_capture()
        result = build_proof_artifact(candidate, capture, "cli_exec", "scan-1", _NOW)

        assert result.candidate_finding_id == "cf-specific-1"

    def test_scan_id_linked(self) -> None:
        from quarry_workflows.run_scan import build_proof_artifact

        candidate = _make_candidate(scan_id="scan-xyz")
        capture = _make_sandbox_capture()
        result = build_proof_artifact(candidate, capture, "cli_exec", "scan-xyz", _NOW)

        assert result.scan_id == "scan-xyz"

    def test_evidence_refs_contain_stdout_ref(self) -> None:
        from quarry_workflows.run_scan import build_proof_artifact

        candidate = _make_candidate()
        capture = _make_sandbox_capture(stdout_ref="art-stdout-123")
        result = build_proof_artifact(candidate, capture, "cli_exec", "scan-1", _NOW)

        ref_ids = [r.id for r in result.evidence_refs]
        assert "art-stdout-123" in ref_ids

    def test_evidence_refs_contain_stderr_ref(self) -> None:
        from quarry_workflows.run_scan import build_proof_artifact

        candidate = _make_candidate()
        capture = _make_sandbox_capture(stderr_ref="art-stderr-456")
        result = build_proof_artifact(candidate, capture, "cli_exec", "scan-1", _NOW)

        ref_ids = [r.id for r in result.evidence_refs]
        assert "art-stderr-456" in ref_ids

    def test_redacted_capture_sets_redacted_status(self) -> None:
        from quarry_workflows.run_scan import build_proof_artifact

        candidate = _make_candidate()
        capture = _make_sandbox_capture(scrubber_hits=3)
        result = build_proof_artifact(candidate, capture, "cli_exec", "scan-1", _NOW)

        assert result.redaction_status == RedactionStatus.REDACTED

    def test_clean_capture_sets_not_required_status(self) -> None:
        from quarry_workflows.run_scan import build_proof_artifact

        candidate = _make_candidate()
        capture = _make_sandbox_capture(scrubber_hits=0)
        result = build_proof_artifact(candidate, capture, "cli_exec", "scan-1", _NOW)

        assert result.redaction_status == RedactionStatus.NOT_REQUIRED

    def test_http_exec_proof_type(self) -> None:
        from quarry_workflows.run_scan import build_proof_artifact

        candidate = _make_candidate()
        capture = _make_sandbox_capture()
        result = build_proof_artifact(candidate, capture, "dynamic_http", "scan-1", _NOW)

        assert result.proof_type == "dynamic_http"

    def test_created_at_set(self) -> None:
        from quarry_workflows.run_scan import build_proof_artifact

        candidate = _make_candidate()
        capture = _make_sandbox_capture()
        result = build_proof_artifact(candidate, capture, "cli_exec", "scan-1", _NOW)

        assert result.created_at == _NOW


# ---------------------------------------------------------------------------
# The prove default at the stage (workflow tests over RunScanWorkflow)
# ---------------------------------------------------------------------------

_RESOLVED_TARGET = ResolvedImageTargetSpec(
    image="example.com/target:1@sha256:" + "b" * 64,
    command=["/bin/target", "{input}"],
    time_limit_seconds=5,
    memory_limit="256m",
    output_limit_bytes=4096,
)


def _stage_finding_dict(finding: CandidateFinding) -> dict[str, Any]:
    return finding.model_copy(update={"scan_id": "scan-1", "workspace_id": "ws-1"}).model_dump(
        mode="json"
    )


class _StageHarness:
    """Scripted hunt/validate/prove activities over the real activity registry.

    Container-engine activities are replaced by in-memory stubs so the whole
    RunScanWorkflow runs against the real Temporal test server without Docker.
    """

    def __init__(self, findings: list[CandidateFinding]) -> None:
        self.findings = findings
        self.visibility_checks = 0
        self.crash_turns: list[Any] = []
        self.generic_proves: list[str] = []
        self.target_runs = 0

    def activities(self) -> list[Any]:
        harness = self

        @activity.defn(name="ensure-target-image")
        def _ensure_image(inp: EnsureTargetImageInput) -> EnsureTargetImageResult:
            digest = _RESOLVED_TARGET.image.rsplit("@", 1)[1]
            return EnsureTargetImageResult(
                image=inp.image,
                image_id=digest,
                repo_digest=_RESOLVED_TARGET.image,
                pulled=False,
            )

        @activity.defn(name="check-staging-visibility")
        def _check_visibility(inp: CheckStagingVisibilityInput) -> None:
            harness.visibility_checks += 1

        @activity.defn(name="hunt-vuln-class")
        def _hunt(task: dict[str, Any], *args: Any) -> list[dict[str, Any]]:
            return [
                _stage_finding_dict(f)
                for f in harness.findings
                if f.vuln_class.value == task["vuln_class"]
            ]

        @activity.defn(name="validate-candidate-finding")
        def _validate(candidate: dict[str, Any], *args: Any) -> dict[str, Any]:
            return {
                "verdict": "needs_proof",
                "credibility": "unrefuted",
                "ensemble": [],
                "reasons": ["scripted needs_proof"],
            }

        @activity.defn(name="calibrate-finding")
        def _calibrate(finding: dict[str, Any], *args: Any) -> dict[str, Any]:
            return {
                "verdict": "inconclusive",
                "severity": finding["severity"],
                "reason": "no dynamic evidence",
            }

        @activity.defn(name="gapfill-coverage")
        def _gapfill(*args: Any) -> list[Any]:
            return []

        @activity.defn(name="prove-finding")
        def _prove(finding: dict[str, Any], *args: Any) -> dict[str, Any]:
            harness.generic_proves.append(finding["id"])
            return {
                "proposed_exec_specs": [],
                "proposed_http_specs": [],
                "verdict": "inconclusive",
                "reasons": ["scripted generic prove"],
            }

        @activity.defn(name="crash-input-turn")
        def _crash_turn(*args: Any) -> dict[str, Any]:
            harness.crash_turns.append(args)
            return {
                "done": True,
                "reasoning": "scripted",
                "reasons": ["scripted: no input proposed"],
                "stop_reason": "final_answer",
                "input_artifact": None,
            }

        @activity.defn(name="target-input-run")
        def _target_run(inp: TargetInputRunInput) -> Any:
            harness.target_runs += 1
            raise AssertionError("target-input-run must not run for a done crash turn")

        overrides = {
            "ensure-target-image": _ensure_image,
            "check-staging-visibility": _check_visibility,
            "hunt-vuln-class": _hunt,
            "validate-candidate-finding": _validate,
            "calibrate-finding": _calibrate,
            "gapfill-coverage": _gapfill,
            "prove-finding": _prove,
            "crash-input-turn": _crash_turn,
            "target-input-run": _target_run,
        }
        result: list[Any] = []
        for fn in discover_activities():
            defn = getattr(fn, "__temporal_activity_definition", None)
            name = defn.name if defn is not None else fn.__name__
            result.append(overrides.get(name, fn))
        return result


async def _run_stage_scan(
    temporal_client: Client,
    tmp_path: Any,
    *,
    findings: list[CandidateFinding],
    vuln_classes: list[VulnerabilityClass],
    proof_enabled: bool,
    image_target: ResolvedImageTargetSpec | None,
) -> tuple[_StageHarness, RunScanResult, QuarryRepository, Scan, list[Any]]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def main():\n    return 0\n", encoding="utf-8")
    harness = _StageHarness(findings)
    db_path = tmp_path / "quarry.db"
    run_input = RunScanInput(
        scan_id="scan-1",
        repo_path=str(repo),
        output_dir=str(tmp_path / "out"),
        db_path=str(db_path),
        vuln_classes=vuln_classes,
        plugins_active=[],
        proof_enabled=proof_enabled,
        image_target=image_target,
        max_coverage_rounds=1,
        exploratory_injection_fraction=0.0,
    )
    executor = ThreadPoolExecutor(max_workers=10)
    try:
        async with Worker(
            temporal_client,
            task_queue="quarry-control",
            workflows=[RunScanWorkflow],
            activities=harness.activities(),
            activity_executor=executor,
            graceful_shutdown_timeout=timedelta(seconds=5),
        ):
            handle = await temporal_client.start_workflow(
                RunScanWorkflow.run,
                run_input,
                id="quarry-scan-scan-1",
                task_queue="quarry-control",
            )
            try:
                result: RunScanResult = await asyncio.wait_for(handle.result(), timeout=90)
            except TimeoutError:
                desc = await handle.describe()
                pending = [
                    (a.activity_type.name, a.last_failure.message if a.last_failure else "")
                    for a in (desc.raw_description.pending_activities or [])
                ]
                raise AssertionError(f"scan timed out; pending activities: {pending}") from None
    finally:
        executor.shutdown(wait=True)
    repo_store = QuarryRepository(db_path)
    scan = repo_store.load_scan("scan-1")
    assert scan is not None
    events = repo_store.load_events("scan-1")
    return harness, result, repo_store, scan, events


class TestProveStageDefaults:
    """scan-orchestration › A started scan may enable the prove loop (at the stage)."""

    async def test_resolved_true_with_an_image_target_runs_prove(
        self, temporal_client: Client, tmp_path: Any
    ) -> None:
        """Resolved true (unset flag + image target): PROVE runs the crash-input loop."""
        candidate = _make_candidate(id="cf-mem").model_copy(
            update={
                "vuln_class": VulnerabilityClass.MEMORY_SAFETY,
                "affected_component": "src/parser.c:8",
            }
        )
        harness, _result, _repo, scan, events = await _run_stage_scan(
            temporal_client,
            tmp_path,
            findings=[candidate],
            vuln_classes=[VulnerabilityClass.MEMORY_SAFETY],
            proof_enabled=True,
            image_target=_RESOLVED_TARGET,
        )

        assert scan.metadata.get("proof_enabled") is True
        assert scan.status == ScanStatus.COMPLETED
        assert harness.visibility_checks == 1
        assert len(harness.crash_turns) == 1
        assert harness.generic_proves == []
        assert harness.target_runs == 0
        completed = [e for e in events if e.event_type == "prove.completed"]
        assert len(completed) == 1
        assert completed[0].payload["findings_attempted"] == "1"
        assert completed[0].payload["proof_artifact_count"] == "0"
        assert any(e.event_type == "crash_input.not_proved" for e in events)

    async def test_resolved_false_without_an_image_target_skips_prove_but_persists_it(
        self, temporal_client: Client, tmp_path: Any
    ) -> None:
        """Resolved false (unset flag + no image target): PROVE is skipped but persisted."""
        candidate = _make_candidate(id="cf-cmd")
        harness, _result, _repo, scan, events = await _run_stage_scan(
            temporal_client,
            tmp_path,
            findings=[candidate],
            vuln_classes=[VulnerabilityClass.COMMAND_INJECTION],
            proof_enabled=False,
            image_target=None,
        )

        assert scan.metadata.get("proof_enabled") is False
        assert scan.status == ScanStatus.COMPLETED
        assert harness.visibility_checks == 0
        assert harness.generic_proves == []
        assert harness.crash_turns == []
        completed = [e for e in events if e.event_type == "prove.completed"]
        assert len(completed) == 1
        assert completed[0].payload["findings_attempted"] == "0"
        assert completed[0].payload["proof_artifact_count"] == "0"

    async def test_explicit_false_with_an_image_target_skips_prove_but_persists_it(
        self, temporal_client: Client, tmp_path: Any
    ) -> None:
        """Explicit false overrides an image target: PROVE is skipped but persisted."""
        candidate = _make_candidate(id="cf-mem").model_copy(
            update={"vuln_class": VulnerabilityClass.MEMORY_SAFETY}
        )
        harness, _result, _repo, scan, events = await _run_stage_scan(
            temporal_client,
            tmp_path,
            findings=[candidate],
            vuln_classes=[VulnerabilityClass.MEMORY_SAFETY],
            proof_enabled=False,
            image_target=_RESOLVED_TARGET,
        )

        assert scan.metadata.get("proof_enabled") is False
        assert scan.status == ScanStatus.COMPLETED
        assert harness.visibility_checks == 0
        assert harness.crash_turns == []
        assert harness.generic_proves == []
        completed = [e for e in events if e.event_type == "prove.completed"]
        assert len(completed) == 1
        assert completed[0].payload["findings_attempted"] == "0"
        assert completed[0].payload["proof_artifact_count"] == "0"

    async def test_explicit_true_without_an_image_target_runs_generic_loop_and_holds_memory_safety(
        self, temporal_client: Client, tmp_path: Any
    ) -> None:
        """Explicit true without an image target: the generic loop attempts a provable
        class while memory_safety stays needs_proof with NO_IMAGE_TARGET_REASON and no attempt."""
        cmd = _make_candidate(id="cf-cmd")
        mem = _make_candidate(id="cf-mem").model_copy(
            update={
                "vuln_class": VulnerabilityClass.MEMORY_SAFETY,
                "affected_component": "src/parser.c:8",
            }
        )
        harness, _result, repo_store, scan, events = await _run_stage_scan(
            temporal_client,
            tmp_path,
            findings=[cmd, mem],
            vuln_classes=[VulnerabilityClass.COMMAND_INJECTION, VulnerabilityClass.MEMORY_SAFETY],
            proof_enabled=True,
            image_target=None,
        )

        assert scan.metadata.get("proof_enabled") is True
        assert scan.status == ScanStatus.COMPLETED
        # The generic loop attempted the command-injection candidate only; the
        # memory-safety candidate never entered prove-finding, crash-input-turn
        # or target-input-run.
        assert harness.generic_proves
        assert set(harness.generic_proves) == {cmd.id}
        assert mem.id not in harness.generic_proves
        assert harness.crash_turns == []
        assert harness.target_runs == 0

        no_image = [e for e in events if e.event_type == "crash_input.no_image_target"]
        assert len(no_image) == 1
        assert no_image[0].payload["finding_id"] == mem.id
        assert no_image[0].payload["reason"] == NO_IMAGE_TARGET_REASON

        persisted = {c.id: c for c in repo_store.load_candidate_findings(scan.id)}
        assert persisted[mem.id].status == FindingStatus.NEEDS_PROOF
