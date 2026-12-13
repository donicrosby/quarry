"""Integration tests: the per-finding crash-input loop (crash-input-proof change).

Drives the loop with fake turn/run activities, the way the workflow dispatches
them: crash -> proved, done -> not_proved, cap -> needs_manual_review, an
infrastructure-failed run consuming its turn, the no-image-target reason, the
non-memory-safety routing, and a resume continuing from persisted records
without repeating a completed run or re-granting the cap.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from quarry.schemas import (
    ArtifactKind,
    ArtifactRef,
    CandidateFinding,
    Confidence,
    FindingStatus,
    RedactionStatus,
    Severity,
    TargetInputCapture,
    TargetInputRunRecord,
    VulnerabilityClass,
)
from quarry_workflows.crash_input_stage import (
    CRASH_INPUT_RUNS_KEY,
    OUTCOME_NEEDS_REVIEW,
    OUTCOME_NOT_PROVED,
    OUTCOME_PROVED,
    build_step_record,
    route_memory_safety,
    run_crash_input_loop,
)

_NOW = datetime(2026, 12, 12, tzinfo=UTC)


def _finding(
    *,
    vuln_class: VulnerabilityClass = VulnerabilityClass.MEMORY_SAFETY,
    metadata: dict[str, Any] | None = None,
) -> CandidateFinding:
    return CandidateFinding(
        id="cf-mem-1",
        scan_id="scan-1",
        workspace_id="local",
        vuln_class=vuln_class,
        title="Heap overflow in parse_row",
        hypothesis="long row overflows the heap buffer",
        affected_component="src/parse.c:42",
        confidence=Confidence.HIGH,
        severity=Severity.HIGH,
        status=FindingStatus.NEEDS_PROOF,
        created_by="hunter",
        created_at=_NOW,
        metadata=metadata or {},
    )


def _input_ref(n: int) -> ArtifactRef:
    return ArtifactRef(
        id=f"input-{n}",
        uri=f"file:///tmp/input-{n}",
        kind=ArtifactKind.TARGET_INPUT,
        content_type="application/octet-stream",
        sha256=f"{n:064x}",
        size_bytes=4,
        created_at=_NOW,
    )


def _capture(
    run_index: int, classification: str, exit_code: int = 0, *, infrastructure: bool = False
) -> TargetInputCapture:
    return TargetInputCapture(
        run_index=run_index,
        exit_code=exit_code,
        timed_out=False,
        elapsed_ms=9,
        classification=classification,
        infrastructure_failure=infrastructure,
        reason="test",
        redaction_status=RedactionStatus.NOT_REQUIRED,
        stdout_artifact_ref=f"out-{run_index}",
        stderr_artifact_ref=f"err-{run_index}",
        artifact_refs=[
            ArtifactRef(
                id=f"out-{run_index}",
                uri=f"file:///tmp/out-{run_index}",
                kind=ArtifactKind.TOOL_STDOUT,
                content_type="text/plain",
                sha256="a" * 64,
                size_bytes=4,
                created_at=_NOW,
            ),
            ArtifactRef(
                id=f"err-{run_index}",
                uri=f"file:///tmp/err-{run_index}",
                kind=ArtifactKind.TOOL_STDERR,
                content_type="text/plain",
                sha256="b" * 64,
                size_bytes=4,
                created_at=_NOW,
            ),
        ],
    )


class _Calls:
    def __init__(self) -> None:
        self.turns: list[tuple[int, int, list[Any]]] = []
        self.runs: list[tuple[str, int]] = []
        self.persisted_candidates: list[CandidateFinding] = []
        self.persisted_finals: list[Any] = []
        self.events: list[tuple[str, dict[str, str]]] = []


def _dispatchers(
    calls: _Calls,
    *,
    proposals: list[ArtifactRef | None],
    captures: list[TargetInputCapture],
    dones: list[bool] | None = None,
    turn_stop: str = "final_answer",
) -> tuple[Any, Any, Any, Any, Any]:
    done_flags = dones or [False] * len(proposals)

    async def dispatch_turn(records: list[Any], runs_used: int) -> dict[str, Any]:
        calls.turns.append((runs_used, len(records), list(records)))
        index = min(len(calls.turns) - 1, len(proposals) - 1)
        proposed = proposals[index]
        return {
            "done": done_flags[index],
            "reasoning": "test",
            "reasons": [],
            "stop_reason": turn_stop,
            "input_artifact": proposed.model_dump(mode="json") if proposed else None,
        }

    async def dispatch_run(input_ref: ArtifactRef, run_index: int) -> dict[str, Any]:
        calls.runs.append((input_ref.id, run_index))
        return captures[len(calls.runs) - 1].model_dump(mode="json")

    async def persist_candidate(candidate: CandidateFinding) -> None:
        calls.persisted_candidates.append(candidate)

    async def persist_final(final: Any) -> None:
        calls.persisted_finals.append(final)

    async def append_event(event_type: str, payload: dict[str, str]) -> None:
        calls.events.append((event_type, payload))

    return dispatch_turn, dispatch_run, persist_candidate, persist_final, append_event


async def _run(
    finding: CandidateFinding, calls: _Calls, dispatchers: tuple[Any, ...], *, max_runs: int = 20
) -> Any:
    turn, run, persist_candidate, persist_final, event = dispatchers
    return await run_crash_input_loop(
        finding=finding,
        scan_id="scan-1",
        max_runs=max_runs,
        dispatch_turn=turn,
        dispatch_run=run,
        persist_candidate=persist_candidate,
        persist_final=persist_final,
        append_event=event,
        now=lambda: _NOW,
    )


def test_routing_sends_only_memory_safety_with_an_image_to_the_loop() -> None:
    assert route_memory_safety(_finding(), has_image_target=True) == "crash_input"
    assert route_memory_safety(_finding(), has_image_target=False) == "needs_proof_without_image"
    other = _finding(vuln_class=VulnerabilityClass.IDOR)
    assert route_memory_safety(other, has_image_target=True) == "generic"
    assert route_memory_safety(other, has_image_target=False) == "generic"


async def test_a_crash_promotes_the_finding_with_its_input_and_capture() -> None:
    calls = _Calls()
    input_ref = _input_ref(0)
    dispatchers = _dispatchers(
        calls,
        proposals=[input_ref],
        captures=[_capture(0, "crashed", -11)],
        dones=[True],
    )
    result = await _run(_finding(), calls, dispatchers)

    assert result.outcome == OUTCOME_PROVED
    assert result.runs_used == 1
    assert result.final_finding is not None
    assert result.final_finding.proof_artifact_ids == ["input-0", "out-0", "err-0"]
    assert result.proof_artifact is not None
    assert result.proof_artifact.proof_type == "crash_input"
    assert result.proof_artifact.quarantine is True
    assert {ref.id for ref in result.proof_artifact.evidence_refs} == {
        "input-0",
        "out-0",
        "err-0",
    }
    assert calls.persisted_finals == [result.final_finding]
    assert calls.persisted_candidates[-1].status is FindingStatus.PROVED
    assert calls.events[-1][0] == "crash_input.proved"


async def test_done_without_a_crash_is_recorded_not_proved() -> None:
    calls = _Calls()
    dispatchers = _dispatchers(calls, proposals=[None], captures=[], dones=[True])
    result = await _run(_finding(), calls, dispatchers)

    assert result.outcome == OUTCOME_NOT_PROVED
    assert result.final_finding is None
    assert calls.persisted_finals == []
    assert calls.events[-1][0] == "crash_input.not_proved"


async def test_cap_exhaustion_records_manual_review_and_stops() -> None:
    calls = _Calls()
    dispatchers = _dispatchers(
        calls,
        proposals=[_input_ref(0), _input_ref(1), _input_ref(2)],
        captures=[_capture(0, "clean"), _capture(1, "clean"), _capture(2, "clean")],
    )
    result = await _run(_finding(), calls, dispatchers, max_runs=2)

    assert result.outcome == OUTCOME_NEEDS_REVIEW
    assert result.runs_used == 2
    assert len(calls.turns) == 2  # no further turn after the cap
    assert calls.events[-1][0] == "crash_input.needs_manual_review"
    assert calls.events[-1][1]["reason"] == "cap_exhausted"


async def test_an_infrastructure_failure_consumes_its_turn_and_is_recorded() -> None:
    calls = _Calls()
    dispatchers = _dispatchers(
        calls,
        proposals=[_input_ref(0), _input_ref(1)],
        captures=[
            _capture(0, "", 125, infrastructure=True),
            _capture(1, "crashed", -11),
        ],
    )
    result = await _run(_finding(), calls, dispatchers)

    assert result.outcome == OUTCOME_PROVED
    assert result.runs_used == 2
    assert result.records[0].infrastructure_failure is True
    assert result.records[0].classification == ""
    assert result.records[1].classification == "crashed"
    run_events = [event for event in calls.events if event[0] == "crash_input.run"]
    assert run_events[0][1]["infrastructure_failure"] == "true"


async def test_a_resume_continues_from_persisted_runs_without_repeating_them() -> None:
    prior: list[TargetInputRunRecord] = []
    for index, classification in enumerate(["clean", "clean"]):
        prior.append(build_step_record(_capture(index, classification), _input_ref(index)))
    finding = _finding(
        metadata={CRASH_INPUT_RUNS_KEY: [record.model_dump(mode="json") for record in prior]}
    )

    calls = _Calls()
    dispatchers = _dispatchers(
        calls,
        proposals=[_input_ref(2)],
        captures=[_capture(2, "crashed", -11)],
    )
    result = await _run(finding, calls, dispatchers, max_runs=20)

    assert result.outcome == OUTCOME_PROVED
    assert result.runs_used == 3
    assert calls.turns[0][:2] == (2, 2)  # saw the two persisted records, started at 2
    assert calls.runs == [("input-2", 2)]
    assert len(calls.persisted_candidates[0].metadata[CRASH_INPUT_RUNS_KEY]) == 3


async def test_a_resume_at_the_cap_does_not_re_grant_it() -> None:
    prior = [build_step_record(_capture(index, "clean"), _input_ref(index)) for index in range(2)]
    finding = _finding(
        metadata={CRASH_INPUT_RUNS_KEY: [record.model_dump(mode="json") for record in prior]}
    )
    calls = _Calls()
    dispatchers = _dispatchers(calls, proposals=[], captures=[])
    result = await _run(finding, calls, dispatchers, max_runs=2)

    assert result.outcome == OUTCOME_NEEDS_REVIEW
    assert calls.turns == []
    assert calls.runs == []
    assert calls.events[-1][1]["reason"] == "cap_exhausted"


async def test_the_turn_budget_stops_the_loop_at_a_boundary() -> None:
    calls = _Calls()
    dispatchers = _dispatchers(
        calls,
        proposals=[_input_ref(0)],
        captures=[_capture(0, "clean")],
        turn_stop="budget_exceeded",
    )
    result = await _run(_finding(), calls, dispatchers)

    assert result.outcome == "budget_exceeded"
    assert result.runs_used == 0
    assert calls.persisted_finals == []
