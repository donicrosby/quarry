"""Tests: a crash is the only promotion for a memory-safety finding.

Pins the promotion helper's output shape (proof artifacts carry the crashing
input and the run's streams, quarantined) and its fail-closed refusals: a clean,
limited, infrastructure-failed or unclassified run never promotes. It also
pins that the generic paths cannot promote a memory-safety finding.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from quarry.schemas import (
    ArtifactKind,
    ArtifactRef,
    CandidateFinding,
    Confidence,
    FindingStatus,
    RedactionStatus,
    Severity,
    SourceRef,
    TargetInputCapture,
    VulnerabilityClass,
)
from quarry_workflows.crash_input_stage import promote_crash_input, route_memory_safety
from quarry_workflows.promotion_stage import promote_with_dynamic_evidence

_NOW = datetime(2026, 12, 12, tzinfo=UTC)


def _finding() -> CandidateFinding:
    return CandidateFinding(
        id="cf-mem-1",
        scan_id="scan-1",
        workspace_id="local",
        vuln_class=VulnerabilityClass.MEMORY_SAFETY,
        title="Heap overflow in parse_row",
        hypothesis="long row overflows the heap buffer",
        affected_component="src/parse.c:42",
        source_refs=[SourceRef(file_path="src/parse.c", start_line=42, end_line=50)],
        confidence=Confidence.HIGH,
        severity=Severity.HIGH,
        status=FindingStatus.NEEDS_PROOF,
        created_by="hunter",
        created_at=_NOW,
    )


def _ref(id_: str, kind: ArtifactKind) -> ArtifactRef:
    return ArtifactRef(
        id=id_,
        uri=f"file:///tmp/{id_}",
        kind=kind,
        content_type="text/plain",
        sha256="c" * 64,
        size_bytes=8,
        created_at=_NOW,
    )


def _capture(classification: str, *, infrastructure: bool = False) -> TargetInputCapture:
    return TargetInputCapture(
        run_index=0,
        exit_code=-11 if classification == "crashed" else 0,
        classification=classification,
        infrastructure_failure=infrastructure,
        reason="test",
        redaction_status=RedactionStatus.NOT_REQUIRED,
        artifact_refs=[
            _ref("out-0", ArtifactKind.TOOL_STDOUT),
            _ref("err-0", ArtifactKind.TOOL_STDERR),
        ],
    )


def test_a_crashed_run_promotes_with_the_input_and_capture() -> None:
    input_ref = _ref("input-0", ArtifactKind.TARGET_INPUT)
    final, proof = promote_crash_input(
        _finding(), _capture("crashed"), input_ref, scan_id="scan-1", now=_NOW
    )

    assert final.proof_artifact_ids == ["input-0", "out-0", "err-0"]
    assert proof.proof_type == "crash_input"
    assert proof.quarantine is True
    assert proof.final_finding_id == final.id
    assert [ref.id for ref in proof.evidence_refs] == ["input-0", "out-0", "err-0"]
    assert proof.description.startswith("crash_input proof for memory_safety")


@pytest.mark.parametrize(
    "classification,infrastructure",
    [("clean", False), ("limited", False), ("", True)],
)
def test_anything_but_a_crash_is_refused(classification: str, infrastructure: bool) -> None:
    with pytest.raises(ValueError, match="promoted only on a crashed run"):
        promote_crash_input(
            _finding(),
            _capture(classification, infrastructure=infrastructure),
            _ref("input-0", ArtifactKind.TARGET_INPUT),
            scan_id="scan-1",
            now=_NOW,
        )


def test_the_generic_dynamic_path_never_promotes_memory_safety() -> None:
    from quarry.schemas import HttpResponseCapture

    capture = HttpResponseCapture(
        status_code=200,
        body_artifact_ref="resp-1",
        request_artifact_ref="req-1",
        elapsed_ms=1,
        redaction_status=RedactionStatus.NOT_REQUIRED,
    )
    assert promote_with_dynamic_evidence(_finding(), capture, "scan-1", _NOW) is None


def test_routing_never_sends_an_exit_zero_generic_capture_at_memory_safety() -> None:
    # The routing decision is what keeps a memory-safety finding away from the
    # generic exit-0-is-proved path; with an image target it goes to the crash
    # loop, and without one it stays needs-proof.
    assert route_memory_safety(_finding(), has_image_target=True) == "crash_input"
    assert route_memory_safety(_finding(), has_image_target=False) == "needs_proof_without_image"
