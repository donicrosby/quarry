"""Tests for the ADR-022 iterative coverage loop pure helpers.

Written RED first — these fail until src/quarry_workflows/coverage_loop.py
exists with cell_key, dedup_new_tasks, and build_feedback_tasks.

All functions under test are pure (no I/O, no datetime.now()/uuid4() calls)
because they run directly inside sandboxed Temporal workflow code — see
docs/decisions/adr-022-iterative-coverage-loop.md and
openspec/changes/iterative-coverage-loop/design.md.
"""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256

from quarry.schemas import (
    AgentTask,
    CallEdge,
    CallGraph,
    CandidateFinding,
    Confidence,
    FinalFinding,
    ReachabilityVerdict,
    ScopeExclusion,
    Severity,
    Trace,
    VulnerabilityClass,
)
from quarry_workflows.coverage_loop import ClassCoverageState, ForcedClassDecision

_NOW = datetime(2026, 7, 9, tzinfo=UTC)


def _make_task(
    vuln_class: VulnerabilityClass,
    scope: str | None,
    source: str = "recon",
    round_index: int = 0,
) -> AgentTask:
    return AgentTask(
        id=f"task-{vuln_class.value}-{scope}-{source}",
        scan_id="scan-1",
        role="hunt",
        task_name=f"hunt-{vuln_class.value}",
        vuln_class=vuln_class,
        scope=scope,
        source=source,  # type: ignore[arg-type]
        round_index=round_index,
        status="pending",
        created_at=_NOW,
    )


def _make_finding(
    finding_id: str,
    vuln_class: VulnerabilityClass,
    affected_component: str,
) -> CandidateFinding:
    return CandidateFinding(
        id=finding_id,
        scan_id="scan-1",
        workspace_id="ws-1",
        vuln_class=vuln_class,
        title="Finding",
        hypothesis="hypothesis",
        affected_component=affected_component,
        confidence=Confidence.HIGH,
        severity=Severity.HIGH,
        created_by="hunter",
        created_at=_NOW,
    )


def _make_trace(
    trace_id: str,
    finding_id: str,
    verdict: ReachabilityVerdict,
) -> Trace:
    return Trace(
        id=trace_id,
        scan_id="scan-1",
        finding_id=finding_id,
        reachable=verdict,
    )


# ---------------------------------------------------------------------------
# cell_key
# ---------------------------------------------------------------------------


class TestCellKey:
    def test_returns_scope_vuln_class_source_tuple(self) -> None:
        from quarry_workflows.coverage_loop import cell_key

        task = _make_task(VulnerabilityClass.XSS, "src/app.py", source="gapfill")
        assert cell_key(task) == ("src/app.py", "xss", "gapfill")

    def test_none_scope_and_vuln_class_preserved(self) -> None:
        from quarry_workflows.coverage_loop import cell_key

        task = AgentTask(
            id="t-1",
            scan_id="scan-1",
            role="hunt",
            task_name="t",
            vuln_class=None,
            scope=None,
            source="recon",
            status="pending",
            created_at=_NOW,
        )
        assert cell_key(task) == (None, None, "recon")


# ---------------------------------------------------------------------------
# dedup_new_tasks
# ---------------------------------------------------------------------------


class TestDedupNewTasks:
    def test_drops_task_matching_already_hunted_cell(self) -> None:
        from quarry_workflows.coverage_loop import cell_key, dedup_new_tasks

        already = _make_task(VulnerabilityClass.IDOR, "src/a.py", source="gapfill")
        new_task = _make_task(VulnerabilityClass.IDOR, "src/a.py", source="gapfill")

        result = dedup_new_tasks([new_task], {cell_key(already)})

        assert result == []

    def test_keeps_task_with_new_cell(self) -> None:
        from quarry_workflows.coverage_loop import dedup_new_tasks

        new_task = _make_task(VulnerabilityClass.IDOR, "src/b.py", source="gapfill")

        result = dedup_new_tasks([new_task], set())

        assert result == [new_task]

    def test_same_cell_distinct_source_is_not_dropped(self) -> None:
        """A feedback and a gapfill task for the same (scope, vuln_class) are distinct cells."""
        from quarry_workflows.coverage_loop import cell_key, dedup_new_tasks

        already_gapfill = _make_task(VulnerabilityClass.SSRF, "src/c.py", source="gapfill")
        feedback_task = _make_task(VulnerabilityClass.SSRF, "src/c.py", source="feedback")

        result = dedup_new_tasks([feedback_task], {cell_key(already_gapfill)})

        assert result == [feedback_task]

    def test_dedupes_within_the_new_batch_itself(self) -> None:
        from quarry_workflows.coverage_loop import dedup_new_tasks

        t1 = _make_task(VulnerabilityClass.XSS, "src/d.py", source="feedback")
        t2 = _make_task(VulnerabilityClass.XSS, "src/d.py", source="feedback")

        result = dedup_new_tasks([t1, t2], set())

        assert len(result) == 1

    def test_empty_new_tasks_returns_empty(self) -> None:
        from quarry_workflows.coverage_loop import dedup_new_tasks

        assert dedup_new_tasks([], set()) == []


# ---------------------------------------------------------------------------
# build_feedback_tasks
# ---------------------------------------------------------------------------


class TestBuildFeedbackTasks:
    def test_reachable_trace_emits_feedback_task_for_caller(self) -> None:
        from quarry_workflows.coverage_loop import build_feedback_tasks

        finding = _make_finding("f-1", VulnerabilityClass.COMMAND_INJECTION, "src/sink.py:10")
        trace = _make_trace("tr-1", "f-1", ReachabilityVerdict.REACHABLE)
        call_graph = CallGraph(
            scan_id="scan-1",
            edges=[
                CallEdge(
                    caller_repo="primary",
                    caller_file="src/handler.py",
                    caller_function="handle",
                    callee_repo="primary",
                    callee_file="src/sink.py",
                    callee_function="sink",
                )
            ],
        )

        tasks = build_feedback_tasks(
            scan_id="scan-1",
            traces=[trace],
            call_graph=call_graph,
            findings=[finding],
            now=_NOW,
        )

        assert len(tasks) == 1
        assert tasks[0].source == "feedback"
        assert tasks[0].vuln_class == VulnerabilityClass.COMMAND_INJECTION
        assert tasks[0].scope == "src/handler.py"

    def test_not_reachable_emits_nothing(self) -> None:
        from quarry_workflows.coverage_loop import build_feedback_tasks

        finding = _make_finding("f-2", VulnerabilityClass.XSS, "src/sink.py:5")
        trace = _make_trace("tr-2", "f-2", ReachabilityVerdict.NOT_REACHABLE)
        call_graph = CallGraph(
            scan_id="scan-1",
            edges=[
                CallEdge(
                    caller_repo="primary",
                    caller_file="src/handler.py",
                    caller_function="handle",
                    callee_repo="primary",
                    callee_file="src/sink.py",
                    callee_function="sink",
                )
            ],
        )

        tasks = build_feedback_tasks(
            scan_id="scan-1",
            traces=[trace],
            call_graph=call_graph,
            findings=[finding],
            now=_NOW,
        )

        assert tasks == []

    def test_indeterminate_emits_nothing(self) -> None:
        from quarry_workflows.coverage_loop import build_feedback_tasks

        finding = _make_finding("f-3", VulnerabilityClass.XSS, "src/sink.py:5")
        trace = _make_trace("tr-3", "f-3", ReachabilityVerdict.INDETERMINATE)
        call_graph = CallGraph(scan_id="scan-1", edges=[])

        tasks = build_feedback_tasks(
            scan_id="scan-1",
            traces=[trace],
            call_graph=call_graph,
            findings=[finding],
            now=_NOW,
        )

        assert tasks == []

    def test_no_callers_in_call_graph_emits_nothing(self) -> None:
        from quarry_workflows.coverage_loop import build_feedback_tasks

        finding = _make_finding("f-4", VulnerabilityClass.SSRF, "src/sink.py:1")
        trace = _make_trace("tr-4", "f-4", ReachabilityVerdict.REACHABLE)
        call_graph = CallGraph(scan_id="scan-1", edges=[])

        tasks = build_feedback_tasks(
            scan_id="scan-1",
            traces=[trace],
            call_graph=call_graph,
            findings=[finding],
            now=_NOW,
        )

        assert tasks == []

    def test_multiple_callers_emit_multiple_distinct_tasks(self) -> None:
        from quarry_workflows.coverage_loop import build_feedback_tasks

        finding = _make_finding("f-5", VulnerabilityClass.SQL_INJECTION, "src/sink.py:1")
        trace = _make_trace("tr-5", "f-5", ReachabilityVerdict.REACHABLE)
        call_graph = CallGraph(
            scan_id="scan-1",
            edges=[
                CallEdge(
                    caller_repo="primary",
                    caller_file="src/a.py",
                    caller_function="a",
                    callee_repo="primary",
                    callee_file="src/sink.py",
                    callee_function="sink",
                ),
                CallEdge(
                    caller_repo="primary",
                    caller_file="src/b.py",
                    caller_function="b",
                    callee_repo="primary",
                    callee_file="src/sink.py",
                    callee_function="sink",
                ),
            ],
        )

        tasks = build_feedback_tasks(
            scan_id="scan-1",
            traces=[trace],
            call_graph=call_graph,
            findings=[finding],
            now=_NOW,
        )

        scopes = {t.scope for t in tasks}
        assert scopes == {"src/a.py", "src/b.py"}

    def test_missing_finding_for_trace_is_skipped(self) -> None:
        from quarry_workflows.coverage_loop import build_feedback_tasks

        trace = _make_trace("tr-6", "unknown-finding", ReachabilityVerdict.REACHABLE)
        call_graph = CallGraph(scan_id="scan-1", edges=[])

        tasks = build_feedback_tasks(
            scan_id="scan-1",
            traces=[trace],
            call_graph=call_graph,
            findings=[],
            now=_NOW,
        )

        assert tasks == []

    def test_deterministic_ids_no_randomness(self) -> None:
        """Two calls with identical inputs must produce identical task ids (sandbox-safe)."""
        from quarry_workflows.coverage_loop import build_feedback_tasks

        finding = _make_finding("f-7", VulnerabilityClass.IDOR, "src/sink.py:1")
        trace = _make_trace("tr-7", "f-7", ReachabilityVerdict.REACHABLE)
        call_graph = CallGraph(
            scan_id="scan-1",
            edges=[
                CallEdge(
                    caller_repo="primary",
                    caller_file="src/handler.py",
                    caller_function="handle",
                    callee_repo="primary",
                    callee_file="src/sink.py",
                    callee_function="sink",
                )
            ],
        )

        tasks_1 = build_feedback_tasks(
            scan_id="scan-1", traces=[trace], call_graph=call_graph, findings=[finding], now=_NOW
        )
        tasks_2 = build_feedback_tasks(
            scan_id="scan-1", traces=[trace], call_graph=call_graph, findings=[finding], now=_NOW
        )

        assert tasks_1[0].id == tasks_2[0].id


# ---------------------------------------------------------------------------
# Class coverage state — the shared computation (class-neutral-gap-rehunt)
# ---------------------------------------------------------------------------


def _make_final(finding_id: str, vuln_class: VulnerabilityClass) -> FinalFinding:
    return FinalFinding(
        id=finding_id,
        scan_id="scan-1",
        workspace_id="ws-1",
        fingerprint=f"fp-{finding_id}",
        vuln_class=vuln_class,
        severity=Severity.HIGH,
        title="Final finding",
        summary="summary",
        validation_result_id="vr-1",
        created_at=_NOW,
    )


def _make_rehunt_task(
    scan_id: str,
    vuln_class: VulnerabilityClass,
    *,
    round_index: int = 1,
) -> AgentTask:
    from quarry_workflows.coverage_loop import class_rehunt_task_id

    return AgentTask(
        id=class_rehunt_task_id(scan_id, vuln_class),
        scan_id=scan_id,
        role="hunt",
        task_name=f"class-rehunt-{vuln_class.value}",
        vuln_class=vuln_class,
        scope=".",
        source="gapfill",
        round_index=round_index,
        status="pending",
        created_at=_NOW,
    )


def _class_state(
    vuln_classes: list[VulnerabilityClass],
    candidates: list[CandidateFinding] | None = None,
    finals: list[FinalFinding] | None = None,
    needs_proof: list[CandidateFinding] | None = None,
) -> list[ClassCoverageState]:
    from quarry_workflows.coverage_loop import class_coverage_state

    return class_coverage_state(vuln_classes, candidates or [], finals or [], needs_proof or [])


class TestClassCoverageState:
    def test_class_coverage_state_counts_candidates_before_validation(self) -> None:
        from quarry_workflows.coverage_loop import class_coverage_state

        candidates = [
            _make_finding("c-1", VulnerabilityClass.SSRF, "src/app.py:10"),
            _make_finding("c-2", VulnerabilityClass.SECRETS, "src/app.py:20"),
        ]

        state = class_coverage_state(
            [VulnerabilityClass.SSRF, VulnerabilityClass.SECRETS], candidates, [], []
        )

        by_class = {record.vuln_class: record for record in state}
        assert by_class[VulnerabilityClass.SSRF].candidate_count == 1
        assert by_class[VulnerabilityClass.SECRETS].candidate_count == 1
        assert by_class[VulnerabilityClass.SSRF].zero_candidate is False
        assert [record.vuln_class for record in state] == [
            VulnerabilityClass.SSRF,
            VulnerabilityClass.SECRETS,
        ]

    def test_class_coverage_state_survivors_are_finals_plus_needs_proof(self) -> None:
        candidates = [_make_finding("c-1", VulnerabilityClass.SSRF, "src/app.py:10")]
        finals = [_make_final("f-1", VulnerabilityClass.SSRF)]
        needs_proof = [_make_finding("c-2", VulnerabilityClass.SSRF, "src/app.py:20")]

        record = _class_state([VulnerabilityClass.SSRF], candidates, finals, needs_proof)[0]

        assert record.candidate_count == 1
        assert record.surviving_count == 2
        assert record.no_survivors is False
        assert record.class_gap is False

    def test_class_coverage_state_discounted_only_class_not_zero(self) -> None:
        discounted = _make_finding("c-1", VulnerabilityClass.SSRF, "src/app.py:10").model_copy(
            update={"credibility_prior": 0.0}
        )

        record = _class_state([VulnerabilityClass.SSRF], [discounted])[0]

        assert record.candidate_count == 1
        assert record.zero_candidate is False
        assert record.surviving_count == 0
        assert record.no_survivors is True


class TestClassRehuntGaps:
    def test_class_rehunt_gaps_once_per_scan(self) -> None:
        from quarry_workflows.coverage_loop import class_rehunt_gaps

        existing = [_make_rehunt_task("scan-1", VulnerabilityClass.SSRF)]

        gaps = class_rehunt_gaps(
            _class_state([VulnerabilityClass.SSRF]),
            scan_id="scan-1",
            existing_tasks=existing,
            scope_exclusions=[],
        )

        assert gaps == []

    def test_class_rehunt_gaps_skips_excluded_class(self) -> None:
        from quarry_workflows.coverage_loop import class_rehunt_gaps

        exclusions = [ScopeExclusion(kind="vuln_class", value="ssrf", reason="out of scope")]

        gaps = class_rehunt_gaps(
            _class_state([VulnerabilityClass.SSRF]),
            scan_id="scan-1",
            existing_tasks=[],
            scope_exclusions=exclusions,
        )

        assert gaps == []

    def test_class_rehunt_gaps_skips_hunted_classwide_cell(self) -> None:
        from quarry_workflows.coverage_loop import class_rehunt_gaps

        # A different task already owns the class-wide ("." , C, "gapfill") cell.
        existing = [_make_task(VulnerabilityClass.SSRF, ".", source="gapfill")]

        gaps = class_rehunt_gaps(
            _class_state([VulnerabilityClass.SSRF]),
            scan_id="scan-1",
            existing_tasks=existing,
            scope_exclusions=[],
        )

        assert gaps == []

    def test_class_rehunt_gaps_skips_forced_class(self) -> None:
        """At most one extra hunt task per class per scan: a forced class is done."""
        from quarry_workflows.coverage_loop import (
            build_forced_class_hunt_tasks,
            class_rehunt_gaps,
        )

        forced = build_forced_class_hunt_tasks(
            [VulnerabilityClass.SSRF], scan_id="scan-1", round_index=1, created_at=_NOW
        )

        gaps = class_rehunt_gaps(
            _class_state([VulnerabilityClass.SSRF]),
            scan_id="scan-1",
            existing_tasks=forced,
            scope_exclusions=[],
        )

        assert gaps == []


# ---------------------------------------------------------------------------
# Post-loop floor helpers (class-coverage-floor)
# ---------------------------------------------------------------------------


def _forced_decisions(
    state: list[ClassCoverageState],
    *,
    existing_tasks: list[AgentTask] | None = None,
    hunted_ids: set[str] | None = None,
    terminal_cells: set[tuple[str, VulnerabilityClass]] | None = None,
    exclusions: list[ScopeExclusion] | None = None,
    stop_reason: str | None = "convergence",
    loop_done: bool = False,
) -> list[ForcedClassDecision]:
    from quarry_workflows.coverage_loop import forced_class_hunt_gaps

    return forced_class_hunt_gaps(
        state,
        scan_id="scan-1",
        existing_tasks=existing_tasks or [],
        hunted_ids=hunted_ids or set(),
        terminal_cells=terminal_cells or set(),
        scope_exclusions=exclusions or [],
        stop_reason=stop_reason,
        loop_done=loop_done,
    )


class TestForcedClassHuntGaps:
    def test_forced_floor_reads_zero_candidate_projection(self) -> None:
        """The floor's trigger is the shared computation's candidate_count == 0."""
        state = _class_state(
            [VulnerabilityClass.SSRF],
            [_make_finding("c-1", VulnerabilityClass.SSRF, "src/app.py:1")],
        )

        assert _forced_decisions(state) == []

    def test_forced_gaps_skip_excluded_rehunted_terminal(self) -> None:
        rehunt = _make_rehunt_task("scan-1", VulnerabilityClass.SECRETS)
        exclusions = [ScopeExclusion(kind="vuln_class", value="ssrf", reason="out of scope")]

        decisions = _forced_decisions(
            _class_state(
                [VulnerabilityClass.SSRF, VulnerabilityClass.SECRETS, VulnerabilityClass.IDOR]
            ),
            existing_tasks=[rehunt],
            hunted_ids={rehunt.id},
            terminal_cells={(".", VulnerabilityClass.IDOR)},
            exclusions=exclusions,
        )

        by_class = {decision.vuln_class: decision for decision in decisions}
        assert by_class[VulnerabilityClass.SSRF].reason == "excluded_by_scope"
        assert by_class[VulnerabilityClass.SECRETS].reason == "class_rehunt_exhausted"
        assert by_class[VulnerabilityClass.IDOR].reason == "terminal_uncovered"
        assert all(decision.action == "skip" for decision in decisions)

    def test_forced_gaps_distinguish_hunted_vs_minted_rehunt(self) -> None:
        rehunt = _make_rehunt_task("scan-1", VulnerabilityClass.SSRF)
        state = _class_state([VulnerabilityClass.SSRF])

        hunted = _forced_decisions(state, existing_tasks=[rehunt], hunted_ids={rehunt.id})[0]
        minted = _forced_decisions(state, existing_tasks=[rehunt])[0]
        budget = _forced_decisions(state, existing_tasks=[rehunt], stop_reason="budget")[0]
        loop_done = _forced_decisions(state, existing_tasks=[rehunt], loop_done=True)[0]

        assert hunted.action == "skip" and hunted.reason == "class_rehunt_exhausted"
        assert minted.action == "drive" and minted.task_id == rehunt.id
        assert budget.action == "skip" and budget.reason == "class_rehunt_unhunted"
        assert loop_done.action == "skip" and loop_done.reason == "class_rehunt_unhunted"

    def test_forced_gaps_budget_never_forces(self) -> None:
        decision = _forced_decisions(_class_state([VulnerabilityClass.SSRF]), stop_reason="budget")[
            0
        ]

        assert decision.action == "skip"
        assert decision.reason == "forced_hunt_skipped_budget"

    def test_forced_once_per_scan(self) -> None:
        from quarry_workflows.coverage_loop import (
            build_forced_class_hunt_tasks,
            forced_class_hunt_task_id,
        )

        state = _class_state([VulnerabilityClass.SSRF])
        existing = build_forced_class_hunt_tasks(
            [VulnerabilityClass.SSRF], scan_id="scan-1", round_index=1, created_at=_NOW
        )
        assert existing[0].id == forced_class_hunt_task_id("scan-1", VulnerabilityClass.SSRF)

        hunted = _forced_decisions(state, existing_tasks=existing, hunted_ids={existing[0].id})[0]
        pending = _forced_decisions(state, existing_tasks=existing)[0]

        # At most once per scan: a hunted forced task skips, a pending one is
        # driven with its own id — never re-minted.
        assert hunted.action == "skip" and hunted.reason == "forced_hunt_exhausted"
        assert pending.action == "drive" and pending.task_id == existing[0].id

    def test_forced_task_shape_and_deterministic_id(self) -> None:
        from quarry_workflows.coverage_loop import build_forced_class_hunt_tasks

        tasks = build_forced_class_hunt_tasks(
            [VulnerabilityClass.SSRF],
            scan_id="scan-1",
            round_index=3,
            created_at=_NOW,
        )
        again = build_forced_class_hunt_tasks(
            [VulnerabilityClass.SSRF],
            scan_id="scan-1",
            round_index=3,
            created_at=_NOW,
        )

        task = tasks[0]
        assert task.id == sha256(b"forced-class-hunt|scan-1|ssrf").hexdigest()[:32]
        assert task.source == "forced-class-hunt"
        assert task.vuln_class == VulnerabilityClass.SSRF
        assert task.scope == "."
        assert task.round_index == 3
        assert task.task_name == "forced-class-hunt-ssrf"
        assert "ssrf" in task.task_prompt
        assert again == tasks


class TestHuntedTaskIds:
    def test_hunted_task_ids_round_cursor(self) -> None:
        from quarry_workflows.coverage_loop import hunted_task_ids

        earlier = _make_task(VulnerabilityClass.XSS, "src/a.py", round_index=0)
        current = _make_task(VulnerabilityClass.XSS, "src/b.py", round_index=1)
        later = _make_task(VulnerabilityClass.XSS, "src/c.py", round_index=2)

        hunted = hunted_task_ids(
            [earlier, current, later],
            executed_ids={current.id},
            start_round=1,
            last_loop_round=None,
        )

        # Earlier rounds ran in a prior execution; the round at the cursor runs
        # now (its executed ids already count); later rounds have not run.
        assert hunted == {earlier.id, current.id}

    def test_hunted_task_ids_loop_done_uses_persisted_round(self) -> None:
        from quarry_workflows.coverage_loop import hunted_task_ids

        ran = _make_task(VulnerabilityClass.XSS, "src/a.py", round_index=2)
        past_end = _make_task(VulnerabilityClass.XSS, "src/b.py", round_index=3)

        hunted = hunted_task_ids(
            [ran, past_end],
            executed_ids=set(),
            start_round=None,
            last_loop_round=2,
        )

        # A loop-done resume re-queues nothing: only tasks stamped at/below the
        # persisted last round count as hunted.
        assert hunted == {ran.id}
