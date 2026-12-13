"""Pure helpers for the ADR-022 iterative coverage loop.

These functions run directly inside sandboxed Temporal workflow code (see
``RunScanWorkflow._run`` in ``run_scan.py``), so — like ``build_coverage_ledger``
in ``quarry_activities.coverage`` — they must be pure: no I/O, no
``datetime.now()``/``uuid4()`` calls. Callers pass in ``now`` explicitly; task
ids are derived deterministically from their inputs instead of randomly
generated, so replay always reproduces the same output.

Design reference: docs/decisions/adr-022-iterative-coverage-loop.md and
openspec/changes/iterative-coverage-loop/design.md.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from math import ceil
from typing import NamedTuple

from quarry.schemas import (
    AgentTask,
    CallGraph,
    CandidateFinding,
    FinalFinding,
    ReachabilityVerdict,
    ScopeExclusion,
    Trace,
    VulnerabilityClass,
)
from quarry_activities.coverage import production_file_classification

CellKey = tuple[str | None, str | None, str]


def cell_key(task: AgentTask) -> CellKey:
    """The idempotency key for a hunt cell: (scope, vuln_class, source).

    Two tasks with the same key target the same coverage cell for the same
    reason — re-queuing one is redundant. A ``source="feedback"`` task and a
    ``source="gapfill"`` task for the same ``(scope, vuln_class)`` are
    deliberately distinct cells (see ADR-022 §Invariants).
    """
    vuln_class = task.vuln_class.value if task.vuln_class is not None else None
    return (task.scope, vuln_class, task.source)


def dedup_new_tasks(
    new_tasks: list[AgentTask],
    already_hunted: set[CellKey],
) -> list[AgentTask]:
    """Drop tasks whose cell is already hunted, so a cell is never re-queued forever.

    Also collapses duplicate cells within *new_tasks* itself (keeping the
    first occurrence), since two edges (gapfill + feedback) could otherwise
    independently emit the same cell in one round.
    """
    seen = set(already_hunted)
    result: list[AgentTask] = []
    for task in new_tasks:
        key = cell_key(task)
        if key in seen:
            continue
        seen.add(key)
        result.append(task)
    return result


def compose_round_tasks(
    agent_tasks: list[AgentTask],
    matrix_tasks: list[AgentTask],
) -> list[AgentTask]:
    """The hunt queue for the loop's first round: agent tasks **plus** matrix tasks.

    Matrix-conditioned tasks (W14) are minted inside the live-exploitation track,
    *before* the coverage loop starts, so they have to be merged into the round
    queue explicitly — otherwise a flagged endpoint is never hunted. Kept as a
    helper (rather than an inline list literal) so the merge has a behavioural
    regression guard: dropping ``matrix_tasks`` here fails its unit test.
    """
    return [*agent_tasks, *matrix_tasks]


def yield_bar(cumulative_findings: int, coverage_yield_threshold: float) -> int:
    """The minimum new distinct findings a round must add to justify the next one.

    ``max(1, ceil(f * C))`` — a fraction of what the scan has already found, so the
    bar *rises* as findings accumulate and later rounds must clear more to keep the
    loop alive. Using a fraction of cumulative findings (rather than a bar indexed
    on the round number) keeps the rule scale-invariant: it adapts to a 3-file CLI
    and a 200-module service alike.

    The ``max(1, ...)`` floor is the grace mechanism: while ``ceil(f * C)`` still
    rounds to 0, only a round that adds *nothing* stops the loop. Returns ``0`` —
    an unreachable bar — when the rule is disabled (``f <= 0``).
    """
    if coverage_yield_threshold <= 0:
        return 0
    return max(1, ceil(coverage_yield_threshold * cumulative_findings))


def loop_stop_reason(
    round_index: int,
    max_rounds: int,
    new_task_count: int,
    over_budget: bool,
    *,
    new_finding_count: int | None = None,
    cumulative_findings: int = 0,
    coverage_yield_threshold: float = 0.0,
) -> str | None:
    """Why the coverage loop should stop after this round, or ``None`` to continue.

    Criteria, in precedence order — the first that applies is the reported reason:

    - ``budget``          the scan budget is exhausted
    - ``convergence``     the round emitted no new hunt tasks (ADR-022)
    - ``finding_plateau`` the round's new distinct findings fell below
      :func:`yield_bar` (rising-bar rule; skipped when disabled or when no
      finding count was supplied)
    - ``round_cap``       the configured ``max_rounds`` is reached

    ``budget`` and ``convergence`` are checked first so their reasons win when
    several criteria apply at once. The rising-bar rule is additive: it can only
    stop the loop *earlier* than the pre-existing criteria, never extend it.
    """
    if over_budget:
        return "budget"
    if new_task_count <= 0:
        return "convergence"
    if (
        coverage_yield_threshold > 0
        and new_finding_count is not None
        and new_finding_count < yield_bar(cumulative_findings, coverage_yield_threshold)
    ):
        return "finding_plateau"
    if round_index + 1 >= max_rounds:
        return "round_cap"
    return None


_NON_WORD = re.compile(r"[^a-zA-Z0-9]+")


def _slug(value: str) -> str:
    return _NON_WORD.sub("-", value).strip("-").lower() or "x"


def _scope_of(task: AgentTask) -> str:
    """The task's scope, normalised to a POSIX path with no trailing slash."""
    return (task.scope or "").replace("\\", "/").strip().strip("/")


def exploratory_gap_paths(
    *,
    hunted_tasks: Iterable[AgentTask],
    finding_paths: Iterable[str],
    scope_exclusions: Iterable[ScopeExclusion],
) -> list[str]:
    """Candidate areas for the exploratory hedge, derived purely in-workflow.

    Walks the distinct scopes of every hunted task plus the files findings
    cite, drops anything the production-code boundary already excludes
    (tests, vendored, generated, build/config) or that a scan-scope exclusion
    removes, and returns the remaining production paths sorted and deduped.
    These are the areas the scan actually touched that an unconstrained
    exploratory investigation can re-examine without threat-model context.
    Deterministic: same inputs, same output.
    """
    investigations: list[str] = []
    for task in hunted_tasks:
        scope = _scope_of(task)
        if scope:
            investigations.append(scope)
    for locator in finding_paths:
        path = locator.replace("\\", "/").split(":", 1)[0].strip().strip("/")
        if path:
            investigations.append(path)

    excluded_values = {
        (exc.value or "").replace("\\", "/").strip().strip("/") for exc in scope_exclusions
    }

    def _is_excluded(path: str) -> bool:
        return any(path == value or path.startswith(f"{value}/") for value in excluded_values)

    candidates: set[str] = set()
    for path in investigations:
        if not path or path == ".":
            continue
        if _is_excluded(path) or production_file_classification(path) is not None:
            continue
        candidates.add(path)
    return sorted(candidates)


def _sink_file(finding: CandidateFinding) -> str | None:
    """The file path portion of a finding's affected_component (strips ':line')."""
    component = (finding.affected_component or "").strip()
    if not component:
        return None
    return component.split(":", 1)[0].replace("\\", "/")


def _callers_of(call_graph: CallGraph, sink_file: str) -> list[tuple[str, str]]:
    """Distinct (caller_file, caller_function) pairs that call into *sink_file*."""
    seen: set[tuple[str, str]] = set()
    callers: list[tuple[str, str]] = []
    for edge in call_graph.edges:
        if edge.callee_file != sink_file:
            continue
        pair = (edge.caller_file, edge.caller_function)
        if pair in seen:
            continue
        seen.add(pair)
        callers.append(pair)
    return callers


def build_feedback_tasks(
    scan_id: str,
    traces: Iterable[Trace],
    call_graph: CallGraph,
    findings: list[CandidateFinding],
    now: datetime,
) -> list[AgentTask]:
    """Emit source="feedback" re-hunt tasks for callers of confirmed-reachable sinks.

    For every trace whose verdict is ``reachable``, walk *call_graph* to find
    the callers of the finding's sink file and emit one ``AgentTask`` per
    distinct caller, deterministically — no model call needed to generate
    these tasks (ADR-022 §84). Traces with any other verdict, or whose
    finding is missing, or whose sink has no known callers, contribute
    nothing.
    """
    findings_by_id = {f.id: f for f in findings}
    tasks: list[AgentTask] = []
    seen_cells: set[CellKey] = set()

    for trace in traces:
        if trace.reachable != ReachabilityVerdict.REACHABLE:
            continue
        finding = findings_by_id.get(trace.finding_id)
        if finding is None:
            continue
        sink_file = _sink_file(finding)
        if sink_file is None:
            continue

        for caller_file, caller_function in _callers_of(call_graph, sink_file):
            key: CellKey = (caller_file, finding.vuln_class.value, "feedback")
            if key in seen_cells:
                continue
            seen_cells.add(key)
            tasks.append(
                AgentTask(
                    id=(
                        f"feedback-{_slug(finding.id)}-{_slug(caller_file)}-"
                        f"{_slug(caller_function)}"
                    ),
                    scan_id=scan_id,
                    role="hunt",
                    task_name=f"feedback-{finding.vuln_class.value}-{_slug(caller_function)}",
                    task_prompt=(
                        f"Reachability confirmed: a {finding.vuln_class.value} sink at "
                        f"{sink_file} is reachable from {caller_file}:{caller_function}. "
                        f"Investigate this call path in {caller_file} for related "
                        f"{finding.vuln_class.value} issues."
                    ),
                    vuln_class=finding.vuln_class,
                    scope=caller_file,
                    source="feedback",
                    status="pending",
                    created_at=now,
                )
            )
    return tasks


# ---------------------------------------------------------------------------
# Class coverage state — the one definition both class-coverage mechanisms read
#
# ``class-neutral-gap-rehunt`` emits the in-loop class-gap re-hunt from it;
# ``class-coverage-floor`` reads its ``candidate_count == 0`` projection after
# the loop. See openspec/changes/class-neutral-gap-rehunt/design.md
# §"The shared computation" (the floor change cites it by path).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClassCoverageState:
    """Per-requested-class coverage state read by both class-coverage mechanisms."""

    vuln_class: VulnerabilityClass
    candidate_count: int
    surviving_count: int

    @property
    def zero_candidate(self) -> bool:
        """True when the class produced no candidate at all — the floor's trigger."""
        return self.candidate_count == 0

    @property
    def no_survivors(self) -> bool:
        """True when candidates existed but none survived — the re-hunt's trigger."""
        return self.candidate_count > 0 and self.surviving_count == 0

    @property
    def class_gap(self) -> bool:
        """True when the class needs its one class-scoped re-hunt."""
        return self.zero_candidate or self.no_survivors


def class_coverage_state(
    requested_classes: Iterable[VulnerabilityClass],
    candidates: Iterable[CandidateFinding],
    finals: Iterable[FinalFinding],
    needs_proof: Iterable[CandidateFinding],
) -> list[ClassCoverageState]:
    """Compute per-requested-class coverage from the workflow accumulators.

    ``candidate_count`` counts every emitter's candidates (hunt tasks,
    deterministic sweeps, the live-exploitation track) before validation
    verdicts and before tier discounting, so a class whose only candidates are
    discounted model judgments is NOT at zero. ``surviving_count`` counts
    promoted finals plus needs-proof retentions; only zero vs non-zero is ever
    read, so a finding present in both lists is harmless.

    Pure and deterministic: requested-class order in, same order out.
    """
    candidate_list = list(candidates)
    final_list = list(finals)
    needs_proof_list = list(needs_proof)
    state: list[ClassCoverageState] = []
    seen: set[VulnerabilityClass] = set()
    for vuln_class in requested_classes:
        if vuln_class in seen:
            continue
        seen.add(vuln_class)
        state.append(
            ClassCoverageState(
                vuln_class=vuln_class,
                candidate_count=sum(1 for c in candidate_list if c.vuln_class == vuln_class),
                surviving_count=(
                    sum(1 for f in final_list if f.vuln_class == vuln_class)
                    + sum(1 for c in needs_proof_list if c.vuln_class == vuln_class)
                ),
            )
        )
    return state


def class_rehunt_task_id(scan_id: str, vuln_class: VulnerabilityClass) -> str:
    """The deterministic id of a class-gap re-hunt task for *vuln_class*.

    One definition serves both the emission (``gapfill_impl``) and the
    once-per-scan guards (``class_rehunt_gaps`` and the floor's hunted-vs-minted
    test), so the two can never drift.
    """
    return sha256(f"class-rehunt|{scan_id}|{vuln_class.value}".encode()).hexdigest()[:32]


def forced_class_hunt_task_id(scan_id: str, vuln_class: VulnerabilityClass) -> str:
    """The deterministic id of a post-loop forced hunt task for *vuln_class*."""
    return sha256(f"forced-class-hunt|{scan_id}|{vuln_class.value}".encode()).hexdigest()[:32]


def class_rehunt_gaps(
    state: Iterable[ClassCoverageState],
    *,
    scan_id: str,
    existing_tasks: Iterable[AgentTask],
    scope_exclusions: Iterable[ScopeExclusion],
) -> list[VulnerabilityClass]:
    """Requested classes in a class-gap state that still need their one re-hunt.

    Excludes classes a mechanism already handled: a re-hunt task with the
    deterministic id already exists (once per class per scan; reads persisted
    tasks, so it survives resume), a forced-class-hunt task already exists (the
    floor's extra pass already ran, and the design's bound is at most one extra
    hunt task per requested class per scan across both mechanisms), a
    ``vuln_class`` scope exclusion would drop the task at the hunt fan-out, and
    a class-wide ``(".", C, "gapfill")`` cell already appears among the existing
    tasks (``dedup_new_tasks`` would drop the emission). The mechanism never
    emits what dedup would drop.

    Returns the classes in requested-class order (deterministic).
    """
    tasks = list(existing_tasks)
    existing_ids = {task.id for task in tasks}
    existing_cells = {cell_key(task) for task in tasks}
    excluded = {str(exc.value) for exc in scope_exclusions if exc.kind == "vuln_class"}
    gaps: list[VulnerabilityClass] = []
    for record in state:
        if not record.class_gap:
            continue
        vuln_class = record.vuln_class
        if vuln_class.value in excluded:
            continue
        if class_rehunt_task_id(scan_id, vuln_class) in existing_ids:
            continue
        if forced_class_hunt_task_id(scan_id, vuln_class) in existing_ids:
            continue
        if (".", vuln_class.value, "gapfill") in existing_cells:
            continue
        gaps.append(vuln_class)
    return gaps


def hunted_task_ids(
    tasks: Iterable[AgentTask],
    *,
    executed_ids: Iterable[str],
    start_round: int | None,
    last_loop_round: int | None,
) -> set[str]:
    """Ids of tasks whose hunt round ran — resume-stable.

    *executed_ids* are the ids hunted by rounds this execution ran. Any other
    task was hunted in a prior execution exactly when its stamped round sits
    behind the resume cursor; on a loop-done cursor (``start_round is None``)
    the last round that ran is read from the persisted round metadata
    (``last_loop_round``), and a task stamped beyond it never ran. The rules
    mirror the round-scoped resume path: a task is re-queued exactly when
    ``round_index >= start_round`` on a round cursor, never on a loop-done one.
    """
    hunted = set(executed_ids)
    for task in tasks:
        if task.id in hunted:
            continue
        if start_round is None:
            if last_loop_round is not None and task.round_index <= last_loop_round:
                hunted.add(task.id)
        elif task.round_index < start_round:
            hunted.add(task.id)
    return hunted


class ForcedClassDecision(NamedTuple):
    """The post-loop floor's decision for one zero-candidate requested class."""

    vuln_class: VulnerabilityClass
    action: str  # "force" | "drive" | "skip"
    reason: str  # outcome token for a skip; "" for force/drive
    task_id: str | None = None


def forced_class_hunt_gaps(
    state: Iterable[ClassCoverageState],
    *,
    scan_id: str,
    existing_tasks: Iterable[AgentTask],
    hunted_ids: Iterable[str],
    terminal_cells: Iterable[tuple[str, VulnerabilityClass]],
    scope_exclusions: Iterable[ScopeExclusion],
    stop_reason: str | None,
    loop_done: bool,
) -> list[ForcedClassDecision]:
    """Decide, per zero-candidate requested class, what the post-loop floor does.

    Decision order — intrinsic reasons win over a budget stop:

    1. excluded by a ``vuln_class`` scope exclusion -> ``excluded_by_scope``;
    2. a re-hunt task for the class exists: hunted -> ``class_rehunt_exhausted``;
       minted but never hunted -> ``drive`` on a post-loop cursor or
       ``class_rehunt_unhunted`` on a budget stop / loop-done resume;
    3. the class-wide ``(".", C)`` cell is terminal -> ``terminal_uncovered``;
    4. a forced task for the class exists (forced at most once per scan):
       hunted -> ``forced_hunt_exhausted``; pending -> ``drive`` (the forced
       round re-hunts it) unless the scan is over budget;
    5. otherwise -> ``force``, or ``forced_hunt_skipped_budget`` on a budget stop.

    ``loop_done`` is a resume past the loop: nothing is re-queued there, so
    nothing is driven. Classes with candidates are not decisions at all.
    """
    tasks = list(existing_tasks)
    tasks_by_id = {task.id: task for task in tasks}
    hunted = set(hunted_ids)
    excluded = {str(exc.value) for exc in scope_exclusions if exc.kind == "vuln_class"}
    terminal = set(terminal_cells)
    budget = stop_reason == "budget"
    decisions: list[ForcedClassDecision] = []
    for record in state:
        vuln_class = record.vuln_class
        if record.candidate_count != 0:
            continue
        if vuln_class.value in excluded:
            decisions.append(ForcedClassDecision(vuln_class, "skip", "excluded_by_scope"))
            continue
        rehunt_id = class_rehunt_task_id(scan_id, vuln_class)
        if rehunt_id in tasks_by_id:
            if rehunt_id in hunted:
                decisions.append(
                    ForcedClassDecision(vuln_class, "skip", "class_rehunt_exhausted", rehunt_id)
                )
            elif budget or loop_done:
                decisions.append(
                    ForcedClassDecision(vuln_class, "skip", "class_rehunt_unhunted", rehunt_id)
                )
            else:
                decisions.append(ForcedClassDecision(vuln_class, "drive", "", rehunt_id))
            continue
        if (".", vuln_class) in terminal:
            decisions.append(ForcedClassDecision(vuln_class, "skip", "terminal_uncovered"))
            continue
        forced_id = forced_class_hunt_task_id(scan_id, vuln_class)
        if forced_id in tasks_by_id:
            if forced_id in hunted or loop_done:
                decisions.append(
                    ForcedClassDecision(vuln_class, "skip", "forced_hunt_exhausted", forced_id)
                )
            elif budget:
                decisions.append(
                    ForcedClassDecision(vuln_class, "skip", "forced_hunt_skipped_budget", forced_id)
                )
            else:
                decisions.append(ForcedClassDecision(vuln_class, "drive", "", forced_id))
            continue
        if budget:
            decisions.append(ForcedClassDecision(vuln_class, "skip", "forced_hunt_skipped_budget"))
            continue
        decisions.append(ForcedClassDecision(vuln_class, "force", ""))
    return decisions


def build_forced_class_hunt_tasks(
    vuln_classes: Iterable[VulnerabilityClass],
    *,
    scan_id: str,
    round_index: int,
    created_at: datetime,
) -> list[AgentTask]:
    """Mint one ``source="forced-class-hunt"`` task per class the floor forces.

    Deterministic ids (``forced-class-hunt|<scan_id>|<class>``) make the
    once-per-scan guard and replay hold: the same class always yields the same
    task id. ``created_at`` is passed in — workflow code may not call
    ``datetime.now()``. No template rendering happens here; ``hunt_impl``
    renders the class template from ``vuln_class``.
    """
    tasks: list[AgentTask] = []
    seen: set[VulnerabilityClass] = set()
    for vuln_class in vuln_classes:
        if vuln_class in seen:
            continue
        seen.add(vuln_class)
        tasks.append(
            AgentTask(
                id=forced_class_hunt_task_id(scan_id, vuln_class),
                scan_id=scan_id,
                role="hunt",
                task_name=f"forced-class-hunt-{vuln_class.value}",
                task_prompt=(
                    f"Forced class-coverage pass: the scan ended with no {vuln_class.value} "
                    f"candidate. Hunt the whole repository for {vuln_class.value}: enumerate "
                    "its sources, sinks, and trust boundaries, then report each candidate "
                    "you can support with concrete evidence."
                ),
                vuln_class=vuln_class,
                scope=".",
                source="forced-class-hunt",
                round_index=round_index,
                status="pending",
                created_at=created_at,
            )
        )
    return tasks
