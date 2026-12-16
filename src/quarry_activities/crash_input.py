"""crash-input-turn activity — the propose side of the crash-input proof loop.

One turn proposes ONE candidate input for the image target. The model calls the
``write_target_input`` tool (bound here to the scan's artifact store, prove-role
only); the tool stores the bytes as a quarantined artifact and returns only the
artifact id, hash and size. The turn then ends, and the workflow dispatches one
run against the image target — the run's exit code, classification and bounded
output come back as the next turn's evidence.

The activity performs no execution of the input: the workflow owns that
dispatch, preserving the propose→dispatch split the exploitation chain uses and
keeping the agent loop bounded by its ordinary iteration and budget contract.
"""

from __future__ import annotations

import contextvars
import json
import threading
from contextlib import suppress
from pathlib import Path
from typing import Any

from pydantic import BaseModel
from temporalio import activity

from quarry.operator_brief import brief_evidence_chunks, parse_operator_brief_json
from quarry.panel_config import DEFAULT_PANEL, RoleConfig
from quarry.schemas import (
    DEFAULT_MAX_OUTPUT_TOKENS,
    DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS,
    DEFAULT_TURN_TIMEOUT_SECONDS,
    ArtifactRef,
    BriefDocument,
    CandidateFinding,
    Provider,
    TargetInputRunRecord,
)
from quarry.target_content import neutralize_target_content_tags
from quarry_activities.event_sink import make_event_sink
from quarry_activities.model_cost import persist_model_invocations
from quarry_artifacts.local import LocalArtifactStore
from quarry_artifacts.store import build_artifact_store, persist_seed_prompt
from quarry_models.agent_log import compute_agent_instance_id
from quarry_models.factory import build_model_client
from quarry_models.loop import ToolCallRequest, run_agent_loop
from quarry_models.mock_client import MockModelClient
from quarry_models.rate_limit import get_limiter
from quarry_models.types import BudgetSpec, PromptProvenance, ProviderPolicy
from quarry_prompts import get_registry
from quarry_prompts.build_prompt import build_prompt, strip_provenance_header
from quarry_tools.registry import load_registry
from quarry_tools.runner import ToolRunner
from quarry_tools.target_input_tool import WriteTargetInputTool

#: The prompt template this turn renders (prove role, one input per turn).
CRASH_INPUT_PROMPT_NAME = "crash_input"
CRASH_INPUT_PROMPT_VERSION = "1.2.0"


class CrashInputTurnResponse(BaseModel):
    """Model output schema for one crash-input turn.

    The model proposes bytes through tool calls (``write_target_input``) and
    signals ``done`` when it has nothing further to try. It never proposes a
    command or a path — the run command is fixed by the scan's image target.
    """

    done: bool = False
    reasoning: str = ""
    reasons: list[str] = []
    tool_calls: list[ToolCallRequest] = []


def _unwrap_target_content(text: str) -> str:
    """Strip ONE canonical wrapper so re-inlining does not nest the tags."""
    stripped = text.strip()
    opening = "<target_content>"
    closing = "</target_content>"
    if stripped.startswith(opening) and stripped.endswith(closing):
        return stripped[len(opening) : -len(closing)]
    return text


def latest_output_evidence(
    records: list[TargetInputRunRecord],
    *,
    store: Any,
) -> list[str]:
    """Read the latest run's bounded streams back as evidence chunks.

    A record carries the full refs, so this works identically on a resume. The
    stored text is already scrubbed and wrapped; one wrapper is stripped here
    because the prompt template places the chunk inside its own
    ``<target_content>`` block, and the text's own tag spellings are then
    neutralized through the shared rule — a run whose output carries the
    closing spelling cannot end the untrusted region early.
    """
    if not records:
        return []
    latest = records[-1]
    chunks: list[str] = []
    for label, raw_json in (
        ("latest run stdout", latest.stdout_artifact_json),
        ("latest run stderr", latest.stderr_artifact_json),
    ):
        if not raw_json:
            continue
        try:
            ref = ArtifactRef.model_validate_json(raw_json)
            text = store.get_bytes(ref).decode("utf-8", errors="replace")
        except Exception:
            continue
        chunks.append(f"{label}:\n{neutralize_target_content_tags(_unwrap_target_content(text))}")
    return chunks


def crash_input_turn_impl(
    *,
    finding: CandidateFinding,
    repo_path: str,
    client: Any,
    scan_id: str,
    image_reference: str,
    prior_runs: list[TargetInputRunRecord] | None = None,
    runs_used: int = 0,
    max_runs: int = 20,
    artifact_store_path: str = "",
    operator_brief: list[BriefDocument] | None = None,
    max_iterations: int = 20,
    budget_spec: BudgetSpec | None = None,
    cost_per_iteration: float = 0.0,
    provider_policy: ProviderPolicy | None = None,
    event_sink: Any | None = None,
    turn_timeout_seconds: int = DEFAULT_TURN_TIMEOUT_SECONDS,
    stream_idle_timeout_seconds: int = DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS,
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
    limiter: Any | None = None,
    artifact_root: str | None = None,
) -> dict[str, Any]:
    """Core turn implementation — callable from the activity and from tests."""
    if budget_spec is None:
        budget_spec = BudgetSpec()
    records = list(prior_runs or [])

    store = build_artifact_store(artifact_store_path)
    write_tool = WriteTargetInputTool(
        store=store,
        scan_id=scan_id,
        candidate_finding_id=finding.id,
    )
    registry = load_registry()
    registry[write_tool.name] = write_tool
    runner = ToolRunner(
        repo_root=Path(repo_path),
        role="prove",
        registry=registry,
    )

    evidence_chunks = brief_evidence_chunks(operator_brief, "prove")
    evidence_chunks.extend(latest_output_evidence(records, store=store))

    prompt = build_prompt(
        registry=get_registry(),
        role="prove",
        name=CRASH_INPUT_PROMPT_NAME,
        version=CRASH_INPUT_PROMPT_VERSION,
        variables={
            "vuln_class": finding.vuln_class.value,
            "finding_title": finding.title,
            "finding_hypothesis": finding.hypothesis,
            "affected_component": finding.affected_component or "",
            "image_reference": image_reference,
            "runs_used": runs_used,
            "max_runs": max_runs,
            "prior_runs_json": json.dumps(
                [record.model_dump(mode="json") for record in records],
                separators=(",", ":"),
            ),
            "evidence_chunks": evidence_chunks,
        },
    )
    _, system_prompt = strip_provenance_header(prompt.messages[0].content)
    initial_message = prompt.messages[1].content

    result = run_agent_loop(
        client=client,
        role="prove",
        agent_kind="prove",
        system_prompt=system_prompt,
        initial_user_message=initial_message,
        runner=runner,
        budget_spec=budget_spec,
        response_model=CrashInputTurnResponse,
        max_iterations=max_iterations,
        cost_per_iteration=cost_per_iteration,
        provider_policy=provider_policy,
        event_sink=event_sink,
        prompt_provenance=PromptProvenance.from_rendered(prompt),
        scan_id=scan_id,
        turn_timeout_seconds=turn_timeout_seconds,
        stream_idle_timeout_seconds=stream_idle_timeout_seconds,
        max_output_tokens=max_output_tokens,
        limiter=limiter,
        agent_instance_id=compute_agent_instance_id("crash_input", scan_id),
        agent_log_store=LocalArtifactStore(artifact_root) if artifact_root else None,
    )

    if artifact_root is not None:
        persist_seed_prompt(
            artifact_root,
            rendered_messages=prompt.messages,
            invocations=client.invocations,
        )

    answer = (
        result.final_answer
        if isinstance(result.final_answer, CrashInputTurnResponse)
        else CrashInputTurnResponse(done=True, reasons=["loop ended without a final answer"])
    )
    proposed = write_tool.written[-1] if write_tool.written else None
    return {
        "done": answer.done,
        "reasoning": answer.reasoning,
        "reasons": list(answer.reasons),
        "stop_reason": result.stop_reason,
        "input_artifact": proposed.model_dump(mode="json") if proposed is not None else None,
        "denied_tools": list(result.unauthorized_tool_denials),
        "iterations_used": result.iterations_used,
    }


@activity.defn(name="crash-input-turn")
def crash_input_turn_activity(
    finding: CandidateFinding | dict[str, Any],
    repo_path: str,
    scan_id: str,
    image_reference: str,
    prior_runs: list[dict[str, Any]] | None = None,
    runs_used: int = 0,
    max_runs: int = 20,
    artifact_store_path: str = "",
    panel_json: str | None = None,
    budget_cap_usd: float | None = None,
    db_path: str | None = None,
    max_iterations: int = 20,
    scan_seed: int | None = None,
    operator_brief_json: str | None = None,
    artifact_root: str | None = None,
) -> dict[str, Any]:
    """Temporal activity: propose one candidate input for the image target."""
    stop_heartbeat = threading.Event()
    ctx = contextvars.copy_context()

    def _heartbeat_loop() -> None:
        while not stop_heartbeat.wait(timeout=30):
            with suppress(Exception):
                ctx.run(activity.heartbeat)

    heartbeat_thread = threading.Thread(target=_heartbeat_loop, daemon=True)
    heartbeat_thread.start()
    try:
        return _crash_input_turn_activity_impl(
            finding=finding,
            repo_path=repo_path,
            scan_id=scan_id,
            image_reference=image_reference,
            prior_runs=prior_runs,
            runs_used=runs_used,
            max_runs=max_runs,
            artifact_store_path=artifact_store_path,
            panel_json=panel_json,
            budget_cap_usd=budget_cap_usd,
            db_path=db_path,
            max_iterations=max_iterations,
            scan_seed=scan_seed,
            operator_brief_json=operator_brief_json,
            artifact_root=artifact_root,
        )
    finally:
        stop_heartbeat.set()
        heartbeat_thread.join(timeout=5)


def _crash_input_turn_activity_impl(
    *,
    finding: CandidateFinding | dict[str, Any],
    repo_path: str,
    scan_id: str,
    image_reference: str,
    prior_runs: list[dict[str, Any]] | None,
    runs_used: int,
    max_runs: int,
    artifact_store_path: str,
    panel_json: str | None,
    budget_cap_usd: float | None,
    db_path: str | None,
    max_iterations: int,
    scan_seed: int | None,
    operator_brief_json: str | None,
    artifact_root: str | None,
) -> dict[str, Any]:
    parsed = (
        finding
        if isinstance(finding, CandidateFinding)
        else CandidateFinding.model_validate(finding)
    )
    records = [TargetInputRunRecord.model_validate(item) for item in (prior_runs or [])]

    if panel_json is not None:
        role_cfg = RoleConfig.model_validate_json(panel_json)
    else:
        role_cfg = DEFAULT_PANEL.get("prove", DEFAULT_PANEL["validate"])

    if role_cfg.provider == Provider.MOCK:
        client: Any = MockModelClient(default=CrashInputTurnResponse())
        policy: ProviderPolicy | None = None
        limiter: Any | None = None
    else:
        client = build_model_client(role_cfg.provider, seed=scan_seed)
        policy = ProviderPolicy(provider=role_cfg.provider.value, model=role_cfg.model)
        limiter = get_limiter(role_cfg.provider.value, "prove", role_cfg.rpm)

    result = crash_input_turn_impl(
        finding=parsed,
        repo_path=repo_path,
        client=client,
        scan_id=scan_id,
        image_reference=image_reference,
        prior_runs=records,
        runs_used=runs_used,
        max_runs=max_runs,
        artifact_store_path=artifact_store_path,
        operator_brief=parse_operator_brief_json(operator_brief_json),
        max_iterations=max_iterations,
        budget_spec=BudgetSpec(max_cost_usd=budget_cap_usd),
        provider_policy=policy,
        event_sink=make_event_sink(db_path, scan_id),
        turn_timeout_seconds=role_cfg.turn_timeout_seconds,
        stream_idle_timeout_seconds=role_cfg.stream_idle_timeout_seconds,
        max_output_tokens=role_cfg.max_output_tokens,
        limiter=limiter,
        artifact_root=artifact_root,
    )
    persist_model_invocations(db_path, scan_id, client)
    return result
