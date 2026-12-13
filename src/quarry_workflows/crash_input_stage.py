"""Crash-input proof stage for RunScanWorkflow (crash-input-proof capability).

A memory-safety finding is proven by a crashing input. The loop mirrors the
exploitation chain's propose→dispatch shape: one turn activity proposes one
candidate input (written as a quarantined artifact through a prove-role tool),
the workflow dispatches one run against the image target, and the run's exit
code, classification and bounded output ride into the next turn. Only a
classified crash promotes the finding.

Everything here is pure orchestration: the activities are injected callables, so
tests drive the loop with fakes and the workflow wires it to
``workflow.execute_activity``. The class lives in the workflow sandbox, so no
I/O, no wall clock (``now`` is injected), and no randomness.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from quarry.schemas import (
    ArtifactRef,
    CandidateFinding,
    FinalFinding,
    FindingStatus,
    ProofArtifact,
    TargetInputCapture,
    TargetInputRunRecord,
    VulnerabilityClass,
)

#: Candidate metadata key carrying the loop's persisted step records.
CRASH_INPUT_RUNS_KEY = "crash_input_runs"

#: Reason recorded when a memory-safety finding has no image target to run on.
NO_IMAGE_TARGET_REASON = (
    "memory-safety finding has no image target on this scan; no generic prove "
    "attempt is spent on it and it stays needs-proof"
)

#: Outcomes of the per-finding loop.
OUTCOME_PROVED = "proved"
OUTCOME_NOT_PROVED = "not_proved"
OUTCOME_NEEDS_REVIEW = "needs_manual_review"
OUTCOME_BUDGET_EXCEEDED = "budget_exceeded"
OUTCOME_NO_IMAGE_TARGET = "no_image_target"


@dataclass(frozen=True)
class CrashInputLoopResult:
    """What one finding's input loop produced."""

    outcome: str
    candidate: CandidateFinding
    runs_used: int
    records: list[TargetInputRunRecord]
    crash_capture: TargetInputCapture | None = None
    input_ref: ArtifactRef | None = None
    final_finding: FinalFinding | None = None
    proof_artifact: ProofArtifact | None = None
    reason: str = ""


DispatchTurn = Callable[[list[TargetInputRunRecord], int], Awaitable[dict[str, Any]]]
DispatchRun = Callable[[ArtifactRef, int], Awaitable[dict[str, Any]]]
PersistCandidate = Callable[[CandidateFinding], Awaitable[Any]]
PersistFinal = Callable[[FinalFinding], Awaitable[Any]]
AppendEvent = Callable[[str, dict[str, str]], Awaitable[Any]]


def route_memory_safety(finding: CandidateFinding, *, has_image_target: bool) -> str:
    """Which proof path a needs-proof finding takes.

    ``crash_input`` only for a memory-safety finding on a scan with an image
    target; ``needs_proof_without_image`` keeps such a finding needs-proof with
    a recorded reason rather than spending a generic attempt on a proof standard
    the generic path cannot satisfy; everything else keeps the existing paths.
    """
    if finding.vuln_class is VulnerabilityClass.MEMORY_SAFETY:
        return "crash_input" if has_image_target else "needs_proof_without_image"
    return "generic"


def persisted_run_records(finding: CandidateFinding) -> list[TargetInputRunRecord]:
    """Read the step records a previous attempt (or a resume) left on the finding."""
    raw = finding.metadata.get(CRASH_INPUT_RUNS_KEY)
    if not isinstance(raw, list):
        return []
    items = cast("list[object]", raw)
    records: list[TargetInputRunRecord] = []
    for item in items:
        try:
            records.append(TargetInputRunRecord.model_validate(item))
        except Exception:
            continue
    return records


def candidate_with_run_records(
    candidate: CandidateFinding, records: list[TargetInputRunRecord]
) -> CandidateFinding:
    """Return *candidate* carrying *records* in its metadata (persisted per run)."""
    return candidate.model_copy(
        update={
            "metadata": {
                **candidate.metadata,
                CRASH_INPUT_RUNS_KEY: [record.model_dump(mode="json") for record in records],
            }
        }
    )


def build_step_record(capture: TargetInputCapture, input_ref: ArtifactRef) -> TargetInputRunRecord:
    """Summarize one run for the next turn and for the persisted record."""
    stdout_json = ""
    stderr_json = ""
    if len(capture.artifact_refs) >= 2:
        stdout_json = capture.artifact_refs[0].model_dump_json()
        stderr_json = capture.artifact_refs[1].model_dump_json()
    return TargetInputRunRecord(
        index=capture.run_index,
        input_artifact_id=input_ref.id,
        input_sha256=input_ref.sha256,
        input_size_bytes=input_ref.size_bytes,
        exit_code=capture.exit_code,
        classification=capture.classification,
        infrastructure_failure=capture.infrastructure_failure,
        timed_out=capture.timed_out,
        elapsed_ms=capture.elapsed_ms,
        stdout_artifact_ref=capture.stdout_artifact_ref,
        stderr_artifact_ref=capture.stderr_artifact_ref,
        stdout_artifact_json=stdout_json,
        stderr_artifact_json=stderr_json,
    )


def promote_crash_input(
    candidate: CandidateFinding,
    capture: TargetInputCapture,
    input_ref: ArtifactRef,
    *,
    scan_id: str,
    now: datetime,
) -> tuple[FinalFinding, ProofArtifact]:
    """Promote a memory-safety finding on a crashed run — and only then.

    The proof artifacts carry the crashing input and the run's streams; the
    final finding's ``proof_artifact_ids`` name them so the report can point at
    exact bytes. Pure function — the caller has already established that
    ``capture.classification == "crashed"``.
    """
    if capture.classification != "crashed":
        msg = (
            "a memory-safety finding is promoted only on a crashed run; got "
            f"{capture.classification or 'no classification'}"
        )
        raise ValueError(msg)
    evidence_ids = [input_ref.id, *[ref.id for ref in capture.artifact_refs]]
    final = FinalFinding(
        id=candidate.id,
        scan_id=scan_id,
        workspace_id="local",
        fingerprint=candidate.metadata.get("fingerprint", candidate.id),
        vuln_class=candidate.vuln_class,
        severity=candidate.severity,
        severity_rationale=candidate.severity_rationale,
        raw_severity=candidate.raw_severity,
        calibrated_severity=candidate.calibrated_severity,
        calibrated_priority=candidate.calibrated_priority,
        firing_rule_ids=list(candidate.firing_rule_ids),
        title=candidate.title,
        summary=candidate.hypothesis,
        affected_component=candidate.affected_component,
        source_refs=candidate.source_refs,
        evidence_path=candidate.evidence_path,
        validation_result_id=f"{candidate.id}-crash-input",
        proof_artifact_ids=evidence_ids,
        created_at=now,
    )
    proof = ProofArtifact(
        id=f"proof-{candidate.id}-crash-input",
        scan_id=scan_id,
        candidate_finding_id=candidate.id,
        final_finding_id=final.id,
        proof_type="crash_input",
        description=(
            "crash_input proof for memory_safety: "
            f"{candidate.title} (exit {capture.exit_code}, {capture.reason})"
        ),
        evidence_refs=[input_ref, *capture.artifact_refs],
        redaction_status=capture.redaction_status,
        quarantine=True,
        created_at=now,
    )
    return final, proof


async def run_crash_input_loop(
    *,
    finding: CandidateFinding,
    scan_id: str,
    max_runs: int,
    dispatch_turn: DispatchTurn,
    dispatch_run: DispatchRun,
    persist_candidate: PersistCandidate,
    persist_final: PersistFinal,
    append_event: AppendEvent,
    now: Callable[[], datetime],
) -> CrashInputLoopResult:
    """Run the per-finding input loop until a crash, the model's done, or the cap.

    Every dispatched run consumes one of *max_runs* (an infrastructure-failed run
    included, so the bound stays deterministic). Step records persist with the
    candidate after each run, so a resume continues from them and never re-grants
    the cap. A crash promotes; the model's done signal without a crash records
    ``not_proved``; cap exhaustion records ``needs_manual_review``.
    """
    if finding.vuln_class is not VulnerabilityClass.MEMORY_SAFETY:
        msg = "crash-input loop is only for memory-safety findings"
        raise ValueError(msg)

    candidate = finding
    records = persisted_run_records(finding)
    if len(records) >= max_runs:
        reason = f"runs-per-finding cap of {max_runs} already reached"
        await append_event(
            "crash_input.needs_manual_review",
            {"finding_id": candidate.id, "reason": "cap_exhausted", "detail": reason},
        )
        return CrashInputLoopResult(
            outcome=OUTCOME_NEEDS_REVIEW,
            candidate=candidate,
            runs_used=len(records),
            records=records,
            reason=reason,
        )

    while len(records) < max_runs:
        turn = await dispatch_turn(list(records), len(records))
        stop_reason = str(turn.get("stop_reason", "final_answer"))
        if stop_reason == "budget_exceeded":
            return CrashInputLoopResult(
                outcome=OUTCOME_BUDGET_EXCEEDED,
                candidate=candidate,
                runs_used=len(records),
                records=records,
                reason="scan budget reached at an activity boundary",
            )
        if stop_reason != "final_answer":
            reason = f"turn ended on {stop_reason} without a proposed input"
            await append_event(
                "crash_input.needs_manual_review",
                {"finding_id": candidate.id, "reason": stop_reason, "detail": reason},
            )
            return CrashInputLoopResult(
                outcome=OUTCOME_NEEDS_REVIEW,
                candidate=candidate,
                runs_used=len(records),
                records=records,
                reason=reason,
            )

        raw_ref = turn.get("input_artifact")
        done = bool(turn.get("done", False))
        if raw_ref is None:
            if done:
                await append_event(
                    "crash_input.not_proved",
                    {"finding_id": candidate.id, "reason": "model_done_without_crash"},
                )
                return CrashInputLoopResult(
                    outcome=OUTCOME_NOT_PROVED,
                    candidate=candidate,
                    runs_used=len(records),
                    records=records,
                    reason="model signalled done without a proposed input",
                )
            reason = "turn proposed no input and did not signal done"
            await append_event(
                "crash_input.needs_manual_review",
                {"finding_id": candidate.id, "reason": "no_input", "detail": reason},
            )
            return CrashInputLoopResult(
                outcome=OUTCOME_NEEDS_REVIEW,
                candidate=candidate,
                runs_used=len(records),
                records=records,
                reason=reason,
            )

        input_ref = ArtifactRef.model_validate(raw_ref)
        run_index = len(records)
        capture = TargetInputCapture.model_validate(await dispatch_run(input_ref, run_index))
        records = [*records, build_step_record(capture, input_ref)]
        candidate = candidate_with_run_records(candidate, records)
        await persist_candidate(candidate)
        await append_event(
            "crash_input.run",
            {
                "finding_id": candidate.id,
                "run_index": str(run_index),
                "exit_code": str(capture.exit_code),
                "classification": capture.classification,
                "infrastructure_failure": "true" if capture.infrastructure_failure else "false",
            },
        )

        if capture.classification == "crashed":
            final, proof = promote_crash_input(
                candidate, capture, input_ref, scan_id=scan_id, now=now()
            )
            candidate = candidate.model_copy(update={"status": FindingStatus.PROVED})
            await persist_candidate(candidate)
            await persist_final(final)
            await append_event(
                "crash_input.proved",
                {
                    "finding_id": candidate.id,
                    "run_index": str(run_index),
                    "exit_code": str(capture.exit_code),
                    "proof_artifact_ids": str(len(final.proof_artifact_ids)),
                },
            )
            return CrashInputLoopResult(
                outcome=OUTCOME_PROVED,
                candidate=candidate,
                runs_used=len(records),
                records=records,
                crash_capture=capture,
                input_ref=input_ref,
                final_finding=final,
                proof_artifact=proof,
            )

        if done:
            await append_event(
                "crash_input.not_proved",
                {"finding_id": candidate.id, "reason": "model_done_without_crash"},
            )
            return CrashInputLoopResult(
                outcome=OUTCOME_NOT_PROVED,
                candidate=candidate,
                runs_used=len(records),
                records=records,
                reason="model signalled done and the run did not crash",
            )

    reason = f"runs-per-finding cap of {max_runs} reached without a crash"
    await append_event(
        "crash_input.needs_manual_review",
        {"finding_id": candidate.id, "reason": "cap_exhausted", "detail": reason},
    )
    return CrashInputLoopResult(
        outcome=OUTCOME_NEEDS_REVIEW,
        candidate=candidate,
        runs_used=len(records),
        records=records,
        reason=reason,
    )
