"""Agent loop: drives multi-turn model interaction inside an activity.

The loop is the engine for all agentic behaviour. It MUST only run inside
Temporal activities, never inside workflow code.

Design:
- Each iteration calls ``client.complete_structured`` with the current message history.
- If the model response contains ``tool_calls`` (a non-empty list of
  ``ToolCallRequest``), the loop executes each call via the ``ToolRunner``,
  scrubs and neutralizes the output before wrapping it in ``<target_content>``
  tags, and appends it as a user message before the next iteration.
- If ``tool_calls`` is empty (or absent), the loop treats the response as the
  final answer and returns ``stop_reason="final_answer"``.
- Hard caps: ``max_iterations`` (returns ``stop_reason="max_iterations"``) and
  ``budget_spec.max_cost_usd`` (returns ``stop_reason="budget_exceeded"``).
- After each turn the guard set is checked; a guard hit returns
  ``stop_reason="guard_triggered"``.
- If the model emits unparseable or schema-violating JSON, the loop re-prompts in-place
  (``parse_retries`` counter, separate from ``max_iterations``). On exhaustion:
  ``stop_reason="schema_rejected"``. Non-parse failures (timeout, etc.) still burn an
  iteration. The repair prompt text lives in ``prompts/_feedback/schema_repair.1.0.0.j2``
  (ADR-019 — no prompt text inline).

ADR-020 re-prompt sub-loop:
- If the model response contains ``proposed_actions`` (a list of ProposedAction),
  ``check_vague_reasoning`` is run on each action before any tool is executed.
- On failure: feedback rendered from ``prompts/_feedback/vague_reasoning.j2``
  (ADR-019 — no prompt text inline), appended as a user message, and the
  turn is re-prompted WITHOUT advancing the real iteration counter.
- After ``reasoning_max_retries`` exhausted: ``stop_reason="reasoning_rejected"``.
"""

from __future__ import annotations

import contextlib
import json
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

from pydantic import BaseModel, ValidationError, model_validator

from quarry.schemas import (
    DEFAULT_MAX_OUTPUT_TOKENS,
    DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS,
    DEFAULT_TURN_TIMEOUT_SECONDS,
    ActionReasoning,
    AgentLoopResult,
    AgentStep,
    ArtifactKind,
    ContextResetEvent,
    ProposedAction,
    ReasoningCheckResult,
)
from quarry_artifacts.store import ArtifactStore, build_artifact_store
from quarry_models.agent_log import (
    AgentLogEvent,
    AgentLogEventType,
    agent_log_key,
    capture_reasoning_text,
    last_model_invocation_id,
)
from quarry_models.guards import check_schema_mismatch, check_vague_reasoning
from quarry_models.redaction import neutralize_target_content_tags, scrub
from quarry_models.types import (
    CHARS_PER_TOKEN,
    BudgetSpec,
    EmptyModelContentError,
    ModelMessage,
    ModelRequest,
    PromptProvenance,
    ProviderPolicy,
    TruncatedModelOutputError,
)
from quarry_prompts import get_registry
from quarry_prompts.build_prompt import build_prompt
from quarry_tools.errors import UnauthorizedToolError

if TYPE_CHECKING:
    from quarry_artifacts.store import ArtifactStore

_log = logging.getLogger(__name__)

# ── Context-window reset (hunter-context-reset) ──────────────────────────────
# On reset the loop keeps the most recent ``_RESET_RECENT_TURNS`` assistant+user
# turn pairs and folds every older turn into one deterministic summary message.
_RESET_STRATEGY = "sliding_window"
_RESET_RECENT_TURNS = 2
# One-line cap on a turn's condensed tool-result observation. A verbose
# read_file/grep output must not re-inflate the context the reset just shrank.
_OBSERVATION_MAX_CHARS = 200


def _invocation_snapshot(client: Any) -> list[Any]:
    records = getattr(client, "invocations", None)
    if not isinstance(records, list):
        return []
    return list(cast("list[Any]", records))


def _has_invocation_records(client: Any) -> bool:
    return isinstance(getattr(client, "invocations", None), list)


def _recorded_cost(invocations: list[Any]) -> float | None:
    total = 0.0
    for invocation in invocations:
        cost = getattr(invocation, "estimated_cost", None)
        if not isinstance(cost, int | float):
            return None
        total += float(cost)
    return total


def _hash_text(text: str) -> str:
    """sha256 hex of *text* — matches build_prompt's part-hash convention."""
    from hashlib import sha256

    return sha256(text.encode("utf-8")).hexdigest()


def _store_rejected_reasoning(
    reasoning: ActionReasoning,
    tool_name: str,
    iteration: int,
    retry: int,
    store: ArtifactStore | None,
    scan_id: str | None,
) -> str:
    """Persist a rejected ActionReasoning as an artifact and return its ArtifactRef.id.

    Falls back to the legacy placeholder string when *store* is None.
    """
    if store is None:
        return f"rejected-reasoning:{tool_name}:{iteration}:{retry}"
    try:
        key = f"reasoning/rejected/{scan_id or 'unknown'}/{iteration}/{retry}-{tool_name}"
        ref = store.put_json(key, reasoning, kind=ArtifactKind.REASONING)
        return ref.id
    except Exception:
        # Non-critical: fall back to placeholder rather than breaking the loop.
        return f"rejected-reasoning:{tool_name}:{iteration}:{retry}"


class ToolCallRequest(BaseModel):
    """A single tool call the model wants to make."""

    tool: str
    inputs: dict[str, Any]

    @model_validator(mode="before")
    @classmethod
    def _normalise_fields(cls, data: Any) -> Any:
        """Accept open-model variants.

        Handles: bare strings ("read_file"), name/kind/tool_name→tool,
        args/arguments/parameters→inputs, and missing inputs defaults to {}.
        """
        if isinstance(data, str):
            return {"tool": data, "inputs": {}}
        if not isinstance(data, dict):
            return data
        d: dict[str, Any] = {str(k): v for k, v in cast("dict[Any, Any]", data).items()}
        if "tool" not in d:
            for alt in ("name", "tool_name", "kind", "function"):
                if alt in d:
                    d["tool"] = d[alt]
                    break
        if "inputs" not in d:
            for alt in ("args", "arguments", "parameters", "input"):
                if alt in d:
                    d["inputs"] = d[alt]
                    break
        if "inputs" not in d:
            d["inputs"] = {}
        return d


def _wrap_tool_result(tool_name: str, scrubbed_output: str) -> str:
    """Neutralize and wrap an already-scrubbed tool result."""
    safe_output = neutralize_target_content_tags(scrubbed_output)
    return f"Tool '{tool_name}' result:\n<target_content>\n{safe_output}\n</target_content>"


def _estimate_tokens(messages: list[ModelMessage]) -> int:
    """Estimate the token count of *messages* with the shared char/4 heuristic.

    Mirrors ``quarry_plugins.budget.enforce_context_budget``: every message's full
    content string is counted, then divided by ``CHARS_PER_TOKEN``. Deterministic
    and dependency-free — a per-model tokenizer is out of scope (proposal Non-goals).
    """
    return sum(len(message.content) for message in messages) // CHARS_PER_TOKEN


def _summarise_value(value: object) -> str:
    """Render one summary field as a stable, single-line JSON literal."""
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return json.dumps(str(value), ensure_ascii=False)


def _collect_structured_items(parsed: object, field: str) -> list[dict[str, Any]]:
    """Collect one list-of-items field from a parsed model response.

    ``hunt``'s response carries ``findings`` / ``coverage_gaps``; other roles'
    response models simply have no such field, so a missing or non-list value
    yields an empty list.
    """
    raw = getattr(parsed, field, None)
    if not isinstance(raw, list):
        return []
    items: list[dict[str, Any]] = []
    for item in cast("list[object]", raw):
        if isinstance(item, BaseModel):
            items.append(item.model_dump(mode="json"))
        elif isinstance(item, dict):
            items.append({str(key): value for key, value in cast("dict[Any, Any]", item).items()})
    return items


def _condense_tool_results(tool_results: list[str]) -> str:
    """Condense one turn's tool results into a single-line observation.

    Keeps the first non-empty line of each result and caps the whole observation,
    so a verbose ``read_file``/``grep`` output cannot re-inflate the context the
    reset exists to shrink.
    """
    lines: list[str] = []
    for result in tool_results:
        first = next((line.strip() for line in result.splitlines() if line.strip()), "")
        if first:
            lines.append(first)
    condensed = " | ".join(lines)
    if len(condensed) > _OBSERVATION_MAX_CHARS:
        condensed = condensed[: _OBSERVATION_MAX_CHARS - 3].rstrip() + "..."
    return condensed


def _build_reset_summary(
    steps: list[AgentStep],
    findings: list[dict[str, Any]],
    gaps: list[dict[str, Any]],
    observations: list[str],
) -> str:
    """Render the deterministic Markdown summary injected on a history reset.

    Sections and keys are fixed so downstream parsers (gapfill, report) can extract
    the compressed state without re-parsing conversation history. Every input is an
    explicit parameter: this builder never reads raw history.
    """
    lines: list[str] = ["## Compressed context", "", "### Findings"]
    for index, finding in enumerate(findings, start=1):
        lines.append(
            f"- finding {index}: title={_summarise_value(finding.get('title', ''))} "
            f"component={_summarise_value(finding.get('affected_component', ''))} "
            f"confidence={_summarise_value(finding.get('confidence', ''))} "
            f"severity={_summarise_value(finding.get('severity', ''))} "
            f"hypothesis={_summarise_value(finding.get('hypothesis', ''))}"
        )
    if not findings:
        lines.append("- none")
    lines.extend(["", "### Coverage Gaps"])
    for index, gap in enumerate(gaps, start=1):
        lines.append(
            f"- gap {index}: area={_summarise_value(gap.get('area', ''))} "
            f"reason={_summarise_value(gap.get('reason', ''))} "
            f"vuln_class={_summarise_value(gap.get('vuln_class', ''))}"
        )
    if not gaps:
        lines.append("- none")
    lines.extend(["", "### Key Observations"])
    for step in steps:
        lines.append(
            f"- step {step.iteration}: tools={_summarise_value(list(step.tool_calls))} "
            f"reasoning={_summarise_value(step.reasoning_summary or '')}"
        )
    lines.extend(f"- {observation}" for observation in observations)
    if not steps and not observations:
        lines.append("- none")
    return "\n".join(lines)


def _reset_history(
    history: list[ModelMessage],
    system_prompt: str,
    task_directive: str,
    summary: str,
    recent_n: int,
) -> list[ModelMessage]:
    """Rebuild *history* as [system, task directive, summary, ...recent turn pairs].

    The task directive keeps its own message: the summary covers turn 1 onward, so
    the pre-turn directive would otherwise be dropped by the reset.
    """
    retained = history[-2 * recent_n :] if recent_n > 0 else []
    return [
        ModelMessage(role="system", content=system_prompt),
        ModelMessage(role="user", content=task_directive),
        ModelMessage(role="user", content=summary),
        *retained,
    ]


def _try_emit(
    event_sink: Callable[[str, dict[str, Any]], None],
    event_type: str,
    payload: dict[str, Any],
) -> None:
    """Call the event sink, swallowing errors so a broken sink never crashes the loop."""
    try:
        event_sink(event_type, payload)
    except Exception:
        _log.warning("event_sink raised on %s; continuing", event_type, exc_info=True)


def _redact_inputs(value: Any) -> Any:
    """Recursively scrub every string in a tool-call input value.

    Tool args (paths, patterns, URLs) are target-influenced and may carry a
    secret literal; running them through the same ``scrub`` chokepoint the
    prompt path uses keeps raw secrets out of the durable per-agent log.
    """
    if isinstance(value, str):
        return scrub(value).text
    if isinstance(value, dict):
        mapping = cast("dict[Any, Any]", value)
        return {str(k): _redact_inputs(v) for k, v in mapping.items()}
    if isinstance(value, list):
        items = cast("list[Any]", value)
        return [_redact_inputs(v) for v in items]
    return value


def _append_log_line(store: ArtifactStore, key: str, entry: AgentLogEvent) -> None:
    """Serialise *entry* as one JSONL line and append it to *key*.

    The store's ``append_bytes`` op writes with ``O_APPEND``, so the line lands
    after any existing lines — a replay appends, it never truncates.  A store
    failure is logged and swallowed: a broken log must never crash the loop.
    """
    try:
        data = entry.model_dump_json(exclude_none=True).encode("utf-8") + b"\n"
        store.append_bytes(
            key,
            data,
            kind=ArtifactKind.AGENT_LOG,
            content_type="application/x-ndjson",
        )
    except Exception:
        _log.warning("agent-log append failed for %s; continuing", key, exc_info=True)


def _render_vague_feedback(
    failed_checks: list[str],
    detail: str,
    tool_name: str,
    retries_remaining: int,
) -> str:
    """Render the vague-reasoning feedback message from the registry template.

    All prompt text lives in the .j2 file (ADR-019). This function only passes
    variables to the template renderer.
    """
    registry = get_registry()
    try:
        prompt = build_prompt(
            registry=registry,
            role="_feedback",
            name="vague_reasoning",
            version="1.0.0",
            variables={
                "tool_name": tool_name,
                "failed_checks": failed_checks,
                "detail": detail,
                "retries_remaining": retries_remaining,
            },
        )
        # The feedback template has only a developer part, which lands in messages[1].
        feedback_text = prompt.messages[1].content if len(prompt.messages) > 1 else ""
        return feedback_text
    except Exception:
        # Fallback — should only happen if the template is missing; never inline text.
        return (
            f"Reasoning for '{tool_name}' failed checks: {', '.join(failed_checks)}. "
            f"{detail}. Retries remaining: {retries_remaining}."
        )


def _render_schema_repair_feedback(
    error_detail: str,
    retries_remaining: int,
) -> str:
    """Render the schema-repair feedback message from the registry template.

    All prompt text lives in the .j2 file (ADR-019). This function only passes
    variables to the template renderer.
    """
    registry = get_registry()
    try:
        prompt = build_prompt(
            registry=registry,
            role="_feedback",
            name="schema_repair",
            version="1.0.0",
            variables={
                "error_detail": error_detail,
                "retries_remaining": retries_remaining,
            },
        )
        # The feedback template has only a developer part, which lands in messages[1].
        feedback_text = prompt.messages[1].content if len(prompt.messages) > 1 else ""
        return feedback_text
    except Exception:
        # Fallback — should only happen if the template is missing; never inline text.
        return (
            f"Response did not match the required schema: {error_detail}. "
            f"Return only a valid JSON object. Retries remaining: {retries_remaining}."
        )


def _render_empty_content_feedback(
    retries_remaining: int,
) -> str:
    """Render the empty-content repair feedback from the registry template.

    All prompt text lives in the .j2 file (ADR-019). This function only passes
    variables to the template renderer.
    """
    registry = get_registry()
    try:
        prompt = build_prompt(
            registry=registry,
            role="_feedback",
            name="empty_content",
            version="1.0.0",
            variables={"retries_remaining": retries_remaining},
        )
        # The feedback template has only a developer part, which lands in messages[1].
        feedback_text = prompt.messages[1].content if len(prompt.messages) > 1 else ""
        return feedback_text
    except Exception:
        # Fallback — should only happen if the template is missing; never inline text.
        return (
            f"Your previous response was empty. Return only a valid JSON object "
            f"in the message content. Retries remaining: {retries_remaining}."
        )


def run_agent_loop(
    *,
    client: Any,
    role: str,
    agent_kind: str = "subsystem",
    system_prompt: str,
    initial_user_message: str,
    runner: Any,
    budget_spec: BudgetSpec,
    response_model: type[BaseModel],
    max_iterations: int = 40,
    cost_per_iteration: float = 0.0,
    reasoning_max_retries: int = 2,
    max_parse_retries: int = 2,
    task_context: dict[str, Any] | None = None,
    provider_policy: ProviderPolicy | None = None,
    event_sink: Callable[[str, dict[str, Any]], None] | None = None,
    # ArtifactStore integration (ADR-020 Phase 7a).  When provided, rejected
    # reasoning is stored as a JSON artifact and the ArtifactRef.id is used as
    # the ref instead of the placeholder string.  Callers that don't pass these
    # get the old placeholder-string behaviour (backward compatible).
    artifact_store_path: str | None = None,
    scan_id: str | None = None,
    # ADR-019 per-part prompt provenance (loop-path-prompt-provenance).  When
    # provided, every turn's request/invocation carries the rendered prompt's
    # per-part hashes so loop-sourced invocations are verifiable.  When None, the
    # loop leaves the hashes empty exactly as before (backward compatible).
    prompt_provenance: PromptProvenance | None = None,
    # Per-turn model-call wall-clock timeout, resolving to the shared default
    # when the caller names no override.
    turn_timeout_seconds: int = DEFAULT_TURN_TIMEOUT_SECONDS,
    # Longest silence tolerated between chunks of one streamed turn; rides the
    # same resolution path as the turn deadline.
    stream_idle_timeout_seconds: int = DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS,
    # Explicit output budget (tokens) every request carries, resolving to the
    # shared default when the caller names no override.
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
    # Per-tier cap on the total number of tool calls this loop may issue (MDASH
    # per-role caps, task 1.3).  ``None`` = bounded only by ``max_iterations``.
    tool_call_cap: int | None = None,
    # Per-loop context-window enforcement (hunter-context-reset).  ``None`` = no
    # limit: history grows unbounded exactly as before.  When set, the loop folds
    # all but the most recent turns into a summary once the accumulated history
    # reaches ``context_window_threshold`` of this limit.  The activity layer
    # resolves both values from the role's ``RoleConfig``.
    context_window_tokens: int | None = None,
    context_window_threshold: float = 0.8,
    # Optional per-(provider, role) rate limiter (MDASH, design D5).  When set,
    # ``limiter.acquire()`` is called once per model turn before dispatch to
    # throttle to the role's configured rpm.  ``None`` = unthrottled.  The limiter
    # lives in the dispatch path (quarry_models), never in workflow code, so it is
    # replay-safe.
    limiter: Any | None = None,
    # Per-agent durable execution log (per-agent-durable-logs).  When BOTH an
    # instance id and a store are given, the loop appends one JSONL line per
    # event (tool_call / tool_result / model_call / stop) to
    # ``agents/<scan_id>/<role>/<instance_id>.jsonl`` via the store's
    # ``append_bytes`` op (append-only, so replay never truncates).  Either
    # absent => no log file is written (backward compatible).
    agent_instance_id: str | None = None,
    agent_log_store: ArtifactStore | None = None,
    # True when this run is a replay of an already-logged task: log lines then
    # carry ``replay: true`` so a replay is distinguishable from the original.
    replay_mode: bool = False,
) -> AgentLoopResult:
    """Run a multi-turn agent loop and return the result.

    Parameters
    ----------
    client:
        A ``ModelClient``-protocol object (``complete_structured`` method).
    role:
        The agent role string (e.g. ``"recon"``).
    system_prompt:
        The system/instruction message.
    initial_user_message:
        The first user message kicking off the loop.
    runner:
        A ``ToolRunner`` that executes tool calls.
    budget_spec:
        Cost cap; ``max_cost_usd`` is checked after each iteration.
    response_model:
        Pydantic model the client should parse into.
    max_iterations:
        Hard iteration cap.
    cost_per_iteration:
        Simulated per-iteration cost in USD (used in tests without real pricing).
    reasoning_max_retries:
        Number of re-prompts allowed per turn when ``check_vague_reasoning`` rejects
        a proposed action. Default 2. On exhaustion: ``stop_reason="reasoning_rejected"``.
        Re-prompt turns do NOT count toward ``max_iterations``.
    max_parse_retries:
        Number of in-place re-prompts allowed per turn when the model response cannot
        be parsed or does not match the schema (``ValidationError``). Default 2. On
        exhaustion: ``stop_reason="schema_rejected"``. These retries do NOT count
        toward ``max_iterations`` (separate counter, reset each real iteration).
        Non-parse failures (timeout, network) still burn a real iteration.
    task_context:
        Context dict for the vagueness guard (e.g. ``{"vuln_class": "xss"}``).
    event_sink:
        Optional callable ``(event_type: str, payload: dict) -> None``. When provided,
        the loop calls it after each accepted or rejected proposed action with scrubbed
        payloads (``agent.action_proposed`` or ``agent.reasoning_rejected``). Raw
        ``args`` and unredacted reasoning text are never passed through the sink.
        Callers (activities) use this to persist ``WorkflowEvent`` rows to the scan DB.
        When a context-window reset fires, the loop additionally emits
        ``agent.context_reset`` with ``agent_kind``, ``iteration``, ``tokens_before``,
        ``tokens_after``, ``turns_compressed`` and ``strategy``.
    context_window_tokens:
        Per-loop context-window limit in tokens (hunter-context-reset). ``None``
        (the default) leaves history unbounded, exactly as before. When set, the
        loop estimates the accumulated history with the shared char/4 heuristic
        after each turn and, once it reaches ``context_window_threshold`` of the
        limit, folds all but the most recent ``_RESET_RECENT_TURNS`` turns into a
        deterministic summary message that enumerates every finding and coverage
        gap seen in the compressed turns.
    context_window_threshold:
        Fraction of ``context_window_tokens`` at which a reset fires. Default 0.8.
    agent_instance_id:
        Deterministic per-agent id (``<role>-<task_id_prefix_8>``). Together with
        ``agent_log_store`` it enables the per-agent durable execution log.
    agent_log_store:
        Artifact store the per-agent JSONL log is appended to. When either this
        or ``agent_instance_id`` is None, no log is written (backward compatible).
    replay_mode:
        True on a replay of an already-logged task; log lines then carry
        ``replay: true`` so a replay is distinguishable from the original run.

    Returns
    -------
    AgentLoopResult
        With one of these stop reasons: ``final_answer``, ``max_iterations``,
        ``budget_exceeded``, ``guard_triggered``, ``reasoning_rejected``,
        ``schema_rejected``, or ``tool_call_cap``.
    """
    steps: list[AgentStep] = []
    total_cost: float = 0.0
    tool_calls_used: int = 0  # cumulative tool calls issued (for tool_call_cap)
    unauthorized_denials: list[str] = []  # tools denied via UnauthorizedToolError
    history: list[ModelMessage] = [
        ModelMessage(role="system", content=system_prompt),
        ModelMessage(role="user", content=initial_user_message),
    ]
    final_answer: BaseModel | None = None
    ctx = task_context or {}
    parsed: Any = None  # last parsed model response; referenced after loop exhaustion

    # Context-window reset bookkeeping (hunter-context-reset): each iteration's
    # structured output and a condensed tool-result summary, retained so a reset
    # summarises exactly the turns it compresses without re-parsing raw history.
    turn_findings: dict[int, list[dict[str, Any]]] = {}
    turn_gaps: dict[int, list[dict[str, Any]]] = {}
    turn_results: dict[int, str] = {}

    # Build the ArtifactStore lazily if a path was provided.  None = no store.
    _store: ArtifactStore | None = (
        build_artifact_store(artifact_store_path) if artifact_store_path else None
    )

    # Per-agent execution log (per-agent-durable-logs).  Resolve the log key once;
    # every emission below is a no-op unless BOTH an instance id and a store were
    # supplied (callers that omit them keep the previous behaviour).  ``_emit_log``
    # stamps the shared envelope so each line is self-attributing.
    _log_store: ArtifactStore | None = agent_log_store
    _log_instance_id: str | None = agent_instance_id
    _log_key: str | None = (
        agent_log_key(scan_id or "unknown", role, _log_instance_id)
        if _log_store is not None and _log_instance_id is not None
        else None
    )

    def _emit_log(event: AgentLogEventType, iteration: int, **fields: Any) -> None:
        if _log_store is None or _log_key is None or _log_instance_id is None:
            return
        _append_log_line(
            _log_store,
            _log_key,
            AgentLogEvent(
                instance_id=_log_instance_id,
                timestamp=datetime.now(UTC),
                event=event,
                iteration=iteration,
                replay=replay_mode,
                **fields,
            ),
        )

    def _finish(result: AgentLoopResult) -> AgentLoopResult:
        """Emit the terminal ``stop`` line (always the final log line), then return."""
        _emit_log(
            "stop",
            result.iterations_used,
            stop_reason=result.stop_reason,
            iterations_used=result.iterations_used,
            total_cost=result.total_cost,
        )
        return result

    # ADR-019 per-part provenance is constant for the loop's lifetime (it describes
    # the seed rendered prompt); compute the request kwargs once and stamp them on
    # every turn's request so each turn's invocation is independently verifiable.
    # ``user_prompt_hash`` is the sha256 of the initial user message (the loop owns
    # the user message it sends), matching the round-trip rule the storage layer uses.
    _request_scan_id = scan_id if scan_id is not None else "loop"
    _provenance_kwargs: dict[str, Any] = {}
    if prompt_provenance is not None:
        _provenance_kwargs = {
            "template_sha256": prompt_provenance.template_sha256,
            "system_prompt_hash": prompt_provenance.part_hashes.get("system", ""),
            "developer_prompt_hash": prompt_provenance.part_hashes.get("developer"),
            "user_prompt_hash": _hash_text(initial_user_message),
            "evidence_hashes": list(prompt_provenance.evidence_hashes),
            "prompt_template_id": prompt_provenance.template_id,
            "prompt_template_version": prompt_provenance.template_version,
        }

    for iteration in range(1, max_iterations + 1):
        # ── Re-prompt sub-loop (reasoning + schema repair) ──────────────────
        # Neither reasoning_retries nor parse_retries advance ``iteration`` (the
        # real-iteration counter). They are separate per-action / per-turn counters.
        reasoning_retries = 0
        # Parse/schema re-prompt counter. Reset each real iteration. On exhaustion:
        # stop_reason="schema_rejected". Does NOT advance the iteration counter.
        parse_retries = 0
        # Set when a non-parse provider failure (timeout, network) occurs. The loop
        # feeds the problem back and consumes this iteration — bounded by max_iterations.
        model_call_failed = False
        # Collect refs for reasoning that was rejected and reprompted this iteration.
        reprompt_rejected_refs: list[str] = []
        # Scrubbed hypothesis of the first accepted ProposedAction (if any).
        accepted_reasoning_summary: str | None = None
        response: Any = None
        parsed: Any = None
        while True:
            req_kwargs: dict[str, Any] = {
                "task_name": f"{role}-loop",
                "scan_id": _request_scan_id,
                "role": role,
                "messages": list(history),
                **_provenance_kwargs,
            }
            if provider_policy is not None:
                req_kwargs["provider_policy"] = provider_policy
            req_kwargs["timeout_seconds"] = turn_timeout_seconds
            req_kwargs["stream_idle_timeout_seconds"] = stream_idle_timeout_seconds
            req_kwargs["max_output_tokens"] = max_output_tokens
            request = ModelRequest(**req_kwargs)  # type: ignore[arg-type]
            _log.info("[%s turn=%d] → model", agent_kind, iteration)
            before_invocations = _invocation_snapshot(client)
            try:
                if limiter is not None:
                    limiter.acquire()
                response = client.complete_structured(request, response_model)
                if _has_invocation_records(client):
                    recorded = _recorded_cost(
                        _invocation_snapshot(client)[len(before_invocations) :]
                    )
                    turn_cost = (
                        recorded
                        if recorded is not None
                        else float(getattr(response, "estimated_cost", 0.0) or 0.0)
                    )
                else:
                    turn_cost = cost_per_iteration + float(
                        getattr(response, "estimated_cost", 0.0) or 0.0
                    )
                total_cost += turn_cost
            except (ValidationError, EmptyModelContentError) as exc:
                # Schema / parse failure — re-prompt in-place without burning iteration.
                after_invocations = _invocation_snapshot(client)
                failed_call_cost = _recorded_cost(after_invocations[len(before_invocations) :])
                if failed_call_cost is not None:
                    total_cost += failed_call_cost
                else:
                    total_cost += cost_per_iteration
                if budget_spec.max_cost_usd is not None and total_cost >= budget_spec.max_cost_usd:
                    return _finish(
                        AgentLoopResult(
                            final_answer=None,
                            steps=steps,
                            iterations_used=iteration,
                            total_cost=total_cost,
                            stop_reason="budget_exceeded",
                            unauthorized_tool_denials=list(unauthorized_denials),
                        )
                    )
                if parse_retries >= max_parse_retries:
                    # Exhausted parse retries — halt cleanly.
                    steps.append(
                        AgentStep(
                            agent_kind=agent_kind,  # type: ignore[arg-type]
                            iteration=iteration,
                            tool_calls=[],
                            model_invocation_id=str(uuid.uuid4()),
                            estimated_cost=cost_per_iteration,
                        )
                    )
                    return _finish(
                        AgentLoopResult(
                            final_answer=None,
                            steps=steps,
                            iterations_used=iteration,
                            total_cost=total_cost,
                            stop_reason="schema_rejected",
                            unauthorized_tool_denials=list(unauthorized_denials),
                        )
                    )
                parse_retries += 1
                retries_remaining = max_parse_retries - parse_retries
                # Render repair feedback from the registry template (ADR-019). An
                # empty reply is its own case: it gets the empty-content feedback
                # and a warning naming it, on the same bounded counter. The label
                # counts the attempted repair, so it starts at 1 and never passes
                # the bound.
                if isinstance(exc, EmptyModelContentError) and not isinstance(
                    exc, TruncatedModelOutputError
                ):
                    _log.warning(
                        "[%s turn=%d] empty-content repair (attempt %d/%d): %s",
                        agent_kind,
                        iteration,
                        parse_retries,
                        max_parse_retries,
                        exc,
                    )
                    feedback = _render_empty_content_feedback(
                        retries_remaining=retries_remaining,
                    )
                else:
                    _log.warning(
                        "[%s turn=%d] schema/parse failure (attempt %d/%d): %s",
                        agent_kind,
                        iteration,
                        parse_retries,
                        max_parse_retries,
                        exc,
                    )
                    feedback = _render_schema_repair_feedback(
                        error_detail=str(exc),
                        retries_remaining=retries_remaining,
                    )
                history.append(ModelMessage(role="assistant", content="(unusable response)"))
                history.append(ModelMessage(role="user", content=feedback))
                continue  # re-prompt this turn (does NOT advance iteration)
            except Exception as exc:
                after_invocations = _invocation_snapshot(client)
                failed_call_cost = _recorded_cost(after_invocations[len(before_invocations) :])
                if failed_call_cost is not None:
                    total_cost += failed_call_cost
                else:
                    total_cost += cost_per_iteration
                if budget_spec.max_cost_usd is not None and total_cost >= budget_spec.max_cost_usd:
                    return _finish(
                        AgentLoopResult(
                            final_answer=None,
                            steps=steps,
                            iterations_used=iteration,
                            total_cost=total_cost,
                            stop_reason="budget_exceeded",
                            unauthorized_tool_denials=list(unauthorized_denials),
                        )
                    )
                # Provider/network failure — burn this iteration, let the model retry later.
                _log.warning(
                    "[%s turn=%d] model call failed (%s: %s); retrying next turn",
                    agent_kind,
                    iteration,
                    type(exc).__name__,
                    exc,
                )
                history.append(ModelMessage(role="assistant", content="(unusable response)"))
                history.append(
                    ModelMessage(
                        role="user",
                        content="The previous request failed (provider or network error). "
                        "Try again with the same intent.",
                    )
                )
                model_call_failed = True
                break  # leave the reasoning sub-loop; the outer loop consumes this turn
            parsed = response.parsed
            # Per-agent log: one model_call line per real model call, carrying the
            # recorded ModelInvocation id so the log cross-references provenance,
            # and the provider's scrubbed, capped reasoning text when it returned one.
            # Clients are duck-typed (loop tests use stand-ins), so a response
            # without the attribute reads as "no reasoning".
            _emit_log(
                "model_call",
                iteration,
                model_invocation_id=last_model_invocation_id(client),
                reasoning_text=capture_reasoning_text(getattr(response, "reasoning_text", None)),
            )
            _log.info(
                "[%s turn=%d] ← %s",
                agent_kind,
                iteration,
                parsed.model_dump_json(exclude_none=True)[:400],
            )

            # Guard: schema mismatch
            if check_schema_mismatch(parsed, response_model):
                steps.append(
                    AgentStep(
                        agent_kind=agent_kind,  # type: ignore[arg-type]
                        iteration=iteration,
                        tool_calls=[],
                        model_invocation_id=str(uuid.uuid4()),
                        estimated_cost=cost_per_iteration,
                    )
                )
                return _finish(
                    AgentLoopResult(
                        final_answer=None,
                        steps=steps,
                        iterations_used=iteration,
                        total_cost=total_cost,
                        stop_reason="guard_triggered",
                        unauthorized_tool_denials=list(unauthorized_denials),
                    )
                )

            # Check proposed_actions reasoning (ADR-020)
            proposed_actions: list[ProposedAction] = []
            raw_actions: list[Any] = getattr(parsed, "proposed_actions", None) or []
            for item in raw_actions:
                if isinstance(item, ProposedAction):
                    proposed_actions.append(item)
                elif isinstance(item, dict):
                    with contextlib.suppress(Exception):
                        proposed_actions.append(ProposedAction.model_validate(item))

            if proposed_actions:
                # Run the vagueness guard on all proposed actions.
                # First failure halts the entire turn (permissive: check one at a time).
                failed_action: ProposedAction | None = None
                failed_check_result: ReasoningCheckResult | None = None
                for pa in proposed_actions:
                    check = check_vague_reasoning(pa, ctx, pa.args)
                    if not check.passed:
                        failed_action = pa
                        failed_check_result = check
                        break

                if failed_action is not None and failed_check_result is not None:
                    if reasoning_retries >= reasoning_max_retries:
                        # Exhausted retries → halt with reasoning_rejected.
                        # Carry the accumulated rejected refs so the audit trail is complete.
                        steps.append(
                            AgentStep(
                                agent_kind=agent_kind,  # type: ignore[arg-type]
                                iteration=iteration,
                                tool_calls=[],
                                model_invocation_id=str(uuid.uuid4()),
                                estimated_cost=cost_per_iteration,
                                rejected_reasoning_refs=list(reprompt_rejected_refs),
                            )
                        )
                        return _finish(
                            AgentLoopResult(
                                final_answer=None,
                                steps=steps,
                                iterations_used=iteration,
                                total_cost=total_cost,
                                stop_reason="reasoning_rejected",
                                unauthorized_tool_denials=list(unauthorized_denials),
                            )
                        )

                    # Re-prompt: render feedback (ADR-019 — all text in .j2)
                    reasoning_retries += 1
                    # Record this rejection for audit.
                    # When an ArtifactStore is available, persist the reasoning as
                    # a JSON artifact and use the ArtifactRef.id as the ref (Phase 7a).
                    reprompt_rejected_refs.append(
                        _store_rejected_reasoning(
                            failed_action.reasoning,
                            failed_action.tool_name,
                            iteration,
                            reasoning_retries,
                            _store,
                            scan_id,
                        )
                    )
                    feedback = _render_vague_feedback(
                        failed_checks=list(failed_check_result.failed_checks),
                        detail=failed_check_result.detail,
                        tool_name=failed_action.tool_name,
                        retries_remaining=reasoning_max_retries - reasoning_retries,
                    )
                    history.append(ModelMessage(role="user", content=feedback))
                    # Emit reasoning_rejected event (scrubbed — no raw args).
                    if event_sink is not None:
                        _try_emit(
                            event_sink,
                            "agent.reasoning_rejected",
                            {
                                "agent_kind": agent_kind,
                                "iteration": str(iteration),
                                "tool_name": failed_action.tool_name,
                                "failed_checks": list(failed_check_result.failed_checks),
                                "retries_remaining": reasoning_max_retries - reasoning_retries,
                            },
                        )
                    continue  # re-prompt this turn (does NOT advance iteration)

            # All proposed_actions passed the guard (or there were none).
            # Capture the scrubbed hypothesis of the first accepted action and emit event.
            if proposed_actions:
                first = proposed_actions[0]
                scrub_result = scrub(first.reasoning.hypothesis)
                accepted_reasoning_summary = scrub_result.text
                # Emit action_proposed event (scrubbed reasoning only — no raw args).
                # The payload names the instance of the log this loop writes under, so
                # a feed serving that log attaches the hypothesis this loop proposed —
                # never a sibling loop's that proposed in the same iteration.
                if event_sink is not None:
                    action_payload: dict[str, Any] = {
                        "agent_kind": agent_kind,
                        "iteration": str(iteration),
                        "tool_name": first.tool_name,
                        "reasoning_summary": accepted_reasoning_summary,
                        "scrubber_hits": scrub_result.hits,
                        "check_result": {"passed": True, "failed_checks": []},
                        "reasoning_retries": reasoning_retries,
                    }
                    if _log_instance_id is not None:
                        action_payload["instance_id"] = _log_instance_id
                    _try_emit(event_sink, "agent.action_proposed", action_payload)
            break
        # ── End of reasoning re-prompt sub-loop ─────────────────────────────

        # The model call failed this turn; consume the iteration and retry. The
        # corrective feedback is already in history. max_iterations bounds it.
        if model_call_failed:
            if not _has_invocation_records(client):
                total_cost += cost_per_iteration
            if budget_spec.max_cost_usd is not None and total_cost >= budget_spec.max_cost_usd:
                return _finish(
                    AgentLoopResult(
                        final_answer=None,
                        steps=steps,
                        iterations_used=iteration,
                        total_cost=total_cost,
                        stop_reason="budget_exceeded",
                        unauthorized_tool_denials=list(unauthorized_denials),
                    )
                )
            continue
        # Past this point the sub-loop completed normally, so both are bound.
        assert response is not None
        assert parsed is not None

        # Structured output this turn contributes to a future reset summary.
        turn_findings[iteration] = _collect_structured_items(parsed, "findings")
        turn_gaps[iteration] = _collect_structured_items(parsed, "coverage_gaps")

        # Extract tool_calls from the response (field is optional on the model)
        tool_calls: list[ToolCallRequest] = []
        raw_calls = getattr(parsed, "tool_calls", None)
        if raw_calls:
            for item in raw_calls:
                if isinstance(item, ToolCallRequest):
                    tool_calls.append(item)
                elif isinstance(item, dict):
                    tool_calls.append(ToolCallRequest.model_validate(item))

        # Per-tier tool_call_cap (task 1.3): once the cap is reached the loop stops
        # issuing tool calls.  A turn that would exceed the remaining budget is
        # truncated to it; a turn with nothing left to spend halts the loop.
        if tool_call_cap is not None and tool_calls:
            remaining = tool_call_cap - tool_calls_used
            if remaining <= 0:
                _last_capped = parsed if isinstance(parsed, response_model) else None
                return _finish(
                    AgentLoopResult(
                        final_answer=_last_capped,
                        steps=steps,
                        iterations_used=iteration,
                        total_cost=total_cost,
                        stop_reason="tool_call_cap",
                        unauthorized_tool_denials=list(unauthorized_denials),
                    )
                )
            if len(tool_calls) > remaining:
                tool_calls = tool_calls[:remaining]

        tool_calls_used += len(tool_calls)
        step_tool_names = [tc.tool for tc in tool_calls]
        steps.append(
            AgentStep(
                agent_kind=agent_kind,  # type: ignore[arg-type]
                iteration=iteration,
                tool_calls=step_tool_names,
                model_invocation_id=str(uuid.uuid4()),
                estimated_cost=cost_per_iteration,
                rejected_reasoning_refs=reprompt_rejected_refs,
                reasoning_summary=accepted_reasoning_summary,
            )
        )

        if not tool_calls:
            _log.info("[%s turn=%d] final answer", agent_kind, iteration)
            # No tool calls → final answer
            final_answer = parsed
            return _finish(
                AgentLoopResult(
                    final_answer=final_answer,
                    steps=steps,
                    iterations_used=iteration,
                    total_cost=total_cost,
                    stop_reason="final_answer",
                    unauthorized_tool_denials=list(unauthorized_denials),
                )
            )

        # Execute tool calls and append results to history
        _log.info("[%s turn=%d] tools: %s", agent_kind, iteration, step_tool_names)
        tool_results: list[str] = []
        for tc in tool_calls:
            # One id pairs the dispatched call's line with its result's line; the
            # result also records the outcome (the log records none otherwise).
            call_id = str(uuid.uuid4())
            # Per-agent log: the full (redacted) args of every dispatched call.
            _emit_log(
                "tool_call",
                iteration,
                tool_name=tc.tool,
                inputs=cast("dict[str, Any]", _redact_inputs(tc.inputs)),
                tool_call_id=call_id,
            )
            try:
                record = runner.run(tc.tool, tc.inputs)
                output_text = record.output
            except UnauthorizedToolError as exc:
                # Role-policy denial — a misconfiguration, not a model mistake.
                # Track it so callers (e.g. dynamic_validate) can fail loud
                # instead of silently producing empty results.
                if tc.tool not in unauthorized_denials:
                    unauthorized_denials.append(tc.tool)
                _log.warning("[%s turn=%d] tool %s failed: %s", agent_kind, iteration, tc.tool, exc)
                failure_text = (
                    f"Tool '{tc.tool}' failed: {type(exc).__name__}: {exc}. "
                    f"Retry with valid arguments (paths must be relative to the repo root, "
                    f"not URL routes)."
                )
                _emit_log(
                    "tool_result",
                    iteration,
                    output=scrub(failure_text).text,
                    tool_call_id=call_id,
                    ok=False,
                )
                tool_results.append(failure_text)
                continue
            except Exception as exc:
                # Any tool failure — bad/missing args, a path that escapes the repo
                # (ToolSecurityError), an unauthorized or unavailable tool, a decode
                # error, etc. — is the model's mistake to recover from, not a fatal
                # error. Feed a descriptive message back so it retries; never crash
                # the activity (which would lose every finding this agent produces).
                _log.warning("[%s turn=%d] tool %s failed: %s", agent_kind, iteration, tc.tool, exc)
                failure_text = (
                    f"Tool '{tc.tool}' failed: {type(exc).__name__}: {exc}. "
                    f"Retry with valid arguments (paths must be relative to the repo root, "
                    f"not URL routes)."
                )
                _emit_log(
                    "tool_result",
                    iteration,
                    output=scrub(failure_text).text,
                    tool_call_id=call_id,
                    ok=False,
                )
                tool_results.append(failure_text)
                continue

            # Redact secrets before the model ever sees the output. scrub() is the
            # secret-redaction chokepoint (redaction MUST stay), so a target file that
            # legitimately contains a secret — which a code-analysis agent must be
            # able to read — reaches the model only as [REDACTED_SECRET_N], never
            # raw. We deliberately do NOT halt the loop here: halting would make
            # the agent unable to analyse any repository that contains a secret,
            # and it added no protection beyond this scrub. The scrubbed text is
            # used for BOTH the model's history and the per-agent log line.
            scrubbed_output = scrub(output_text).text
            _emit_log(
                "tool_result",
                iteration,
                output=scrubbed_output,
                tool_call_id=call_id,
                ok=True,
            )
            tool_results.append(_wrap_tool_result(tc.tool, scrubbed_output))

        # Condensed tool-call result summary for a future reset summary.
        turn_results[iteration] = _condense_tool_results(tool_results)

        # Record the model's actual JSON response so open models don't echo our
        # synthetic summary string back on the next turn.
        history.append(ModelMessage(role="assistant", content=parsed.model_dump_json()))
        history.append(ModelMessage(role="user", content="\n\n".join(tool_results)))

        # Budget check after executing tools
        if budget_spec.max_cost_usd is not None and total_cost >= budget_spec.max_cost_usd:
            return _finish(
                AgentLoopResult(
                    final_answer=None,
                    steps=steps,
                    iterations_used=iteration,
                    total_cost=total_cost,
                    stop_reason="budget_exceeded",
                    unauthorized_tool_denials=list(unauthorized_denials),
                )
            )

        # ── Context-window enforcement (hunter-context-reset) ───────────────
        # History has been appended for this turn; if it now reaches the role's
        # threshold, fold every turn except the most recent _RESET_RECENT_TURNS into
        # the summary before the next model call. No limit = no estimation at all.
        if context_window_tokens is not None:
            tokens_before = _estimate_tokens(history)
            if tokens_before >= int(context_window_tokens * context_window_threshold):
                turns_compressed = iteration - _RESET_RECENT_TURNS
                if turns_compressed >= 1:
                    compressed_steps = [
                        step for step in steps if step.iteration <= turns_compressed
                    ]
                    compressed_range = range(1, turns_compressed + 1)
                    summary = _build_reset_summary(
                        compressed_steps,
                        [f for i in compressed_range for f in turn_findings.get(i, [])],
                        [g for i in compressed_range for g in turn_gaps.get(i, [])],
                        [
                            f"result {i}: {turn_results[i]}"
                            for i in compressed_range
                            if turn_results.get(i)
                        ],
                    )
                    new_history = _reset_history(
                        history,
                        system_prompt,
                        initial_user_message,
                        summary,
                        _RESET_RECENT_TURNS,
                    )
                    reset_event = ContextResetEvent(
                        iteration=iteration,
                        tokens_before=tokens_before,
                        tokens_after=_estimate_tokens(new_history),
                        turns_compressed=turns_compressed,
                        strategy=_RESET_STRATEGY,
                    )
                    history = new_history
                    steps[-1] = steps[-1].model_copy(update={"context_reset": reset_event})
                    _log.info(
                        "[%s turn=%d] context reset: %d turns compressed, %d→%d tokens",
                        agent_kind,
                        iteration,
                        reset_event.turns_compressed,
                        reset_event.tokens_before,
                        reset_event.tokens_after,
                    )
                    if event_sink is not None:
                        _try_emit(
                            event_sink,
                            "agent.context_reset",
                            {
                                "agent_kind": agent_kind,
                                "iteration": str(iteration),
                                "tokens_before": reset_event.tokens_before,
                                "tokens_after": reset_event.tokens_after,
                                "turns_compressed": reset_event.turns_compressed,
                                "strategy": reset_event.strategy,
                            },
                        )

    # Exhausted iterations — preserve findings from the last response if the model
    # never submitted a clean final answer (no tool_calls). This prevents losing
    # findings that the model reported alongside tool_calls in its last turn.
    _last_response = parsed if isinstance(parsed, response_model) else None
    return _finish(
        AgentLoopResult(
            final_answer=_last_response,
            steps=steps,
            iterations_used=max_iterations,
            total_cost=total_cost,
            stop_reason="max_iterations",
            unauthorized_tool_denials=list(unauthorized_denials),
        )
    )
