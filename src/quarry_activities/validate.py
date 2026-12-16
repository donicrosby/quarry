"""Validate activity — adversarial review of each CandidateFinding.

The validator receives only a ValidatorClaim (file, lines, vuln_class, description).
It must never receive the hunter reasoning, tool trace, provider, or model name.
See ADR-021 for the independence boundary specification.

All model calls happen inside this Temporal activity, never in workflow code.
"""

from __future__ import annotations

import contextvars
import threading
import uuid
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from pydantic import BaseModel, model_validator
from temporalio import activity

from quarry.panel_config import (
    DEFAULT_PANEL,
    CredibilityConfig,
    ModelTier,
    RoleConfig,
    TierKind,
    resolve_tier,
)
from quarry.schemas import (
    DEFAULT_MAX_OUTPUT_TOKENS,
    DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS,
    DEFAULT_TURN_TIMEOUT_SECONDS,
    AgentTask,
    CandidateFinding,
    ChecklistItem,
    ChecklistOutcome,
    CredibilityLevel,
    EnsembleJudgement,
    JudgementVerdict,
    Provider,
    ValidationResult,
    VulnerabilityClass,
)
from quarry_activities.corroborator import (
    CASCADE_STEP_FREE_SIGNAL,
    CASCADE_STEP_FREE_TOOL,
    CascadeCounters,
    CascadeEvaluators,
    CascadeOutcome,
    CascadeStep,
    Corroborator,
)
from quarry_activities.event_sink import make_event_sink
from quarry_activities.model_cost import persist_model_invocations
from quarry_activities.verdict_evaluators import (
    LiveProbeEvidence,
    evaluate_live_verdict_with_source,
)
from quarry_artifacts.local import LocalArtifactStore
from quarry_artifacts.store import persist_seed_prompt
from quarry_models.agent_log import compute_agent_instance_id
from quarry_models.checklist import enforce_checklist_invariants
from quarry_models.credibility import compute_credibility, credibility_prior_for
from quarry_models.factory import build_model_client
from quarry_models.loop import ToolCallRequest, run_agent_loop
from quarry_models.mitigation_gate import sanitize_checklist_fails
from quarry_models.mock_client import MockModelClient
from quarry_models.rate_limit import get_limiter
from quarry_models.types import BudgetSpec, PromptProvenance, ProviderPolicy
from quarry_models.validation import validate_claim_from_finding
from quarry_persistence.counters import (
    MODEL_COUNTER_NAME,
    PROBE_COUNTER_NAME,
    InProcessBudgetCounter,
    SqliteBudgetCounter,
    initialize_credibility_counters,
)
from quarry_persistence.db import create_sqlite_engine
from quarry_persistence.repositories import QuarryRepository
from quarry_plugins.context.kb_context import KbContextInjectorPlugin
from quarry_prompts import get_registry
from quarry_prompts.build_prompt import build_prompt, strip_provenance_header
from quarry_tools.registry import load_registry
from quarry_tools.runner import ToolRunner


class ValidateResponse(BaseModel):
    """Model output schema for the validate agent loop."""

    verdict: str = "validated"
    reasons: list[str] = []
    tool_calls: list[ToolCallRequest] = []


class RefuteResponse(BaseModel):
    """Model output schema for the debater (refute) agent loop.

    The debater argues to refute the candidate and emits NO new findings — its
    ``refuted`` flag is the only stance it contributes to the ensemble.

    A bare ``refuted=True`` with no reasons is a degenerate refutation (the
    model kept the false-positive default without grounding it in code) and is
    rejected at the schema boundary when any other field was populated — an
    untouched all-default instance is allowed so the safe default stance can be
    constructed programmatically.
    """

    refuted: bool = False
    reasons: list[str] = []
    tool_calls: list[ToolCallRequest] = []

    @model_validator(mode="after")
    def _refute_must_be_grounded(self) -> RefuteResponse:
        if self.refuted and not self.reasons and self.tool_calls:
            msg = (
                "refuted=true with tool calls but empty reasons is not a "
                "grounded verdict; name the disproving evidence (cite "
                "file:line) or set refuted=false."
            )
            raise ValueError(msg)
        return self


class ChecklistRefuteResponse(RefuteResponse):
    """Model output schema for the negative-constraint checklist refuter.

    The stance defaults to the false-positive position (``refuted=True``): a
    finding stands only when the checklist discharges that default from code.
    A FAIL checklist entry requires a rejecting (``refuted=True``) stance —
    the model validator enforces that invariant at the boundary.
    """

    refuted: bool = True
    checklist: list[ChecklistItem] = []
    reasons: list[str] = []
    tool_calls: list[ToolCallRequest] = []

    @model_validator(mode="after")
    def _fail_requires_rejecting_stance(self) -> ChecklistRefuteResponse:
        failed = [i for i in self.checklist if i.outcome is ChecklistOutcome.FAIL]
        if failed and not self.refuted:
            names = ", ".join(i.constraint.value for i in failed)
            msg = (
                f"checklist constraint(s) {names} are FAIL but the stance is "
                "non-rejecting (refuted=false); a FAIL requires a rejecting stance. "
                "Re-emit with refuted=true or correct the checklist entry."
            )
            raise ValueError(msg)
        if self.refuted and not failed and not self.reasons and self.checklist:
            msg = (
                "refuted=true with a recorded checklist but no FAIL entry and "
                "empty reasons is not a grounded verdict; name the constraint "
                "that fails with code evidence (or give reasons citing "
                "file:line), or set refuted=false."
            )
            raise ValueError(msg)
        return self


def _last_invocation_id(client: Any) -> str | None:
    """Provenance link: id of the model's most recent recorded invocation."""
    invocations = getattr(client, "invocations", None)
    if not isinstance(invocations, (list, tuple)) or not invocations:
        return None
    last = cast("Any", invocations[-1])
    candidate_id = getattr(last, "id", None)
    return candidate_id if isinstance(candidate_id, str) else None


# ---------------------------------------------------------------------------
# Corroboration cascade wiring (credibility-economics)
# ---------------------------------------------------------------------------


def _same_target(a: CandidateFinding, b: CandidateFinding) -> bool:
    """Whether two findings assert the same target hypothesis.

    The hypothesis is class-specific: the same component cited under a different
    ``vuln_class`` is a DIFFERENT hypothesis, so a class mismatch is never a
    match. This closes a cross-class free-corroboration spoof — a prompt-injected
    hunter that echoes a grounded finding's ``affected_component`` under another
    class must not harvest step-2 corroboration from it.

    ``root_cause_key`` is the canonical target key; when either finding lacks it
    the cited component is compared instead. No key at all on both sides is
    never treated as a match — two keyless findings are not evidence about each
    other.
    """
    if a.vuln_class != b.vuln_class:
        return False
    if a.root_cause_key and b.root_cause_key:
        return a.root_cause_key == b.root_cause_key
    return bool(a.affected_component) and a.affected_component == b.affected_component


def _free_corroboration_step(
    db_path: str | None,
    finding: CandidateFinding,
) -> CascadeStep | None:
    """Step 2 of the cascade: free corroboration from already-stored findings.

    Returns ``FREE_TOOL_CORROBORATION`` when another finding on the same target
    is tool-grounded, ``FREE_SIGNAL_CORROBORATION`` when two or more distinct
    originating models independently produced a finding on the same target, and
    ``None`` (fall through) otherwise. With no persistence store there is
    nothing to corroborate against, so the step falls through.
    """
    if db_path is None:
        return None
    stored = QuarryRepository(db_path).load_candidate_findings(finding.scan_id)
    others = [f for f in stored if f.id != finding.id and _same_target(f, finding)]
    if any(f.grounded for f in others):
        return CASCADE_STEP_FREE_TOOL
    models = {
        f.originating_model_id for f in (*others, finding) if f.originating_model_id is not None
    }
    if len(models) >= 2:
        return CASCADE_STEP_FREE_SIGNAL
    return None


def _live_probe_evidence(raw: object) -> LiveProbeEvidence | None:
    """Build ``LiveProbeEvidence`` from a finding's recorded probe payload.

    Deny-by-default: a missing or malformed payload yields ``None`` (the caller
    then treats the probe as inconclusive and falls through to the debater)
    rather than raising inside the activity.
    """
    if not isinstance(raw, dict):
        return None
    values = cast("dict[str, Any]", raw)
    status = values.get("status_code")
    if not isinstance(status, int):
        return None
    additional_raw = values.get("additional")
    additional: list[LiveProbeEvidence] = []
    if isinstance(additional_raw, list):
        for item in cast("list[object]", additional_raw):
            parsed = _live_probe_evidence(item)
            if parsed is not None:
                additional.append(parsed)
    body = values.get("body_text")
    duration = values.get("duration_seconds")
    injected = values.get("injected_delay_seconds")
    return LiveProbeEvidence(
        status_code=status,
        body_text=body if isinstance(body, str) else None,
        additional=tuple(additional),
        duration_seconds=float(duration) if isinstance(duration, (int, float)) else None,
        injected_delay_seconds=float(injected) if isinstance(injected, (int, float)) else None,
    )


def _deterministic_probe_verdict(finding: CandidateFinding) -> str | None:
    """Step 4 of the cascade: the existing per-class registry, deterministic mode.

    Reuses :func:`evaluate_live_verdict_with_source` over whatever probe evidence
    the finding already carries (``metadata["live_probe"]``) — status/marker/
    boolean-differential/timing checks only, never a model call. A finding with
    no recorded probe evidence has nothing to evaluate, so the step returns
    ``None`` and the cascade SKIPS step 4 without spending a probe unit (then
    falling through to the debater).

    DEVIATION (recorded): no stage in the current pipeline writes
    ``metadata["live_probe"]`` — the only producer of live-probe evidence would
    be the AGENTIC_VALIDATE/dynamic-probe stage, which runs AFTER this
    VALIDATION-stage activity and lands its results as proof artifacts, not on
    the finding's metadata. Until a producer populates ``metadata["live_probe"]``
    at (or before) VALIDATION, step 4 is skipped for every finding in production
    and its ``probe_oracle`` scenarios are reachable only when the evidence is
    supplied directly (as the integration test does). Plumbing a real probe-
    evidence producer is a follow-up change; the cascade no longer drains the
    probe budget on the missing input.
    """
    evidence = _live_probe_evidence(finding.metadata.get("live_probe"))
    if evidence is None:
        return None
    verdict, _source = evaluate_live_verdict_with_source(finding.vuln_class, evidence)
    return verdict


def _run_cascade(
    *,
    finding: CandidateFinding,
    config: CredibilityConfig,
    db_path: str | None,
    debater: Any,
) -> CascadeOutcome:
    """Build the cascade's counters/evaluators for *finding* and run it."""
    prior, _discount = credibility_prior_for(
        grounded=finding.grounded,
        originating_model_id=finding.originating_model_id,
    )
    if db_path is None:
        counters = CascadeCounters(
            probe=InProcessBudgetCounter(config.probe_budget, unlimited=config.probe_unlimited),
            model=InProcessBudgetCounter(config.model_budget, unlimited=config.model_unlimited),
        )
    else:
        initialize_credibility_counters(
            db_path=db_path,
            scan_id=finding.scan_id,
            probe_budget=config.probe_budget,
            model_budget=config.model_budget,
        )
        engine = create_sqlite_engine(db_path)
        counters = CascadeCounters(
            probe=SqliteBudgetCounter(
                engine,
                finding.scan_id,
                PROBE_COUNTER_NAME,
                unlimited=config.probe_unlimited,
            ),
            model=SqliteBudgetCounter(
                engine,
                finding.scan_id,
                MODEL_COUNTER_NAME,
                unlimited=config.model_unlimited,
            ),
        )
    evaluators = CascadeEvaluators(
        free_corroboration=lambda f: _free_corroboration_step(db_path, f),
        probe=_deterministic_probe_verdict,
        debater=debater,
        severity_threshold=config.severity_threshold,
    )
    corroborator = Corroborator(severity_threshold=config.severity_threshold)
    return corroborator.decide(finding, prior, counters, evaluators)


# Prompt template versions for the validate ensemble. v1.1.0 adds the
# presence-based clause (secrets claims have no source→sink path to re-derive;
# the artifact itself is the claim) — v1.0.0 structurally rejected every
# hardcoded-secret claim via the mandatory trust_boundary check. v1.2.0 adds
# the redaction-disclosure notice: validators were rejecting genuine secrets
# because the scrubber's own [REDACTED_SECRET_N] mask read as a placeholder.
VALIDATE_PROMPT_VERSION = "1.2.0"
REFUTE_PROMPT_VERSION = "1.3.0"


def _run_debater(
    *,
    finding: CandidateFinding,
    claim: Any,
    repo_path: str,
    debater_client: Any,
    debater_tier: ModelTier,
    max_iterations: int,
    budget_spec: BudgetSpec,
    cost_per_iteration: float,
    event_sink: Any | None,
    turn_timeout_seconds: int,
    stream_idle_timeout_seconds: int,
    max_output_tokens: int,
    limiter: Any | None,
    checklist_enabled: bool = False,
    artifact_root: str | None = None,
    replay_mode: bool = False,
) -> tuple[RefuteResponse | None, list[ChecklistItem]]:
    """Run the independent debater's refute loop over the same claim.

    Reuses the ADR-021 independence boundary — the debater sees only the
    ValidatorClaim, never the reasoner's verdict, reasoning, or trace.

    Returns the refute response plus the recorded negative-constraint checklist
    (empty when the checklist flag is off — the legacy binary refuter path).
    """
    runner = ToolRunner(
        repo_root=Path(repo_path),
        role="validate",
        registry=load_registry(),
    )
    registry = get_registry()
    prompt = build_prompt(
        registry=registry,
        role="validate",
        name=debater_tier.prompt_regime or "refute",
        version=REFUTE_PROMPT_VERSION,
        variables={
            "vuln_class": claim.vuln_class.value,
            "file": claim.file or "",
            "line_start": claim.line_start,
            "line_end": claim.line_end,
            "description": claim.description,
            "affected_code_snippet": claim.affected_code_snippet,
        },
    )
    _, system_prompt = strip_provenance_header(prompt.messages[0].content)
    initial_message = prompt.messages[1].content

    policy: ProviderPolicy | None = None
    if debater_tier.provider != Provider.MOCK:
        policy = ProviderPolicy(provider=debater_tier.provider.value, model=debater_tier.model)

    result = run_agent_loop(
        client=debater_client,
        role="validate",
        agent_kind="validate",
        system_prompt=system_prompt,
        initial_user_message=initial_message,
        runner=runner,
        budget_spec=budget_spec,
        response_model=ChecklistRefuteResponse if checklist_enabled else RefuteResponse,
        max_iterations=max_iterations,
        cost_per_iteration=cost_per_iteration,
        provider_policy=policy,
        event_sink=event_sink,
        prompt_provenance=PromptProvenance.from_rendered(prompt),
        scan_id=finding.scan_id,
        turn_timeout_seconds=turn_timeout_seconds,
        stream_idle_timeout_seconds=stream_idle_timeout_seconds,
        max_output_tokens=max_output_tokens,
        limiter=limiter,
        # The debater is a distinct agent instance from the reasoner but shares
        # the same role/finding, so its log file carries a "-debater" suffix to
        # avoid interleaving the two loops' lines in one file.
        agent_instance_id=f"{compute_agent_instance_id('validate', finding.id)}-debater",
        agent_log_store=LocalArtifactStore(artifact_root) if artifact_root else None,
        replay_mode=replay_mode,
    )
    final = result.final_answer
    if isinstance(final, ChecklistRefuteResponse):
        checklist = enforce_checklist_invariants(
            verdict="rejected" if final.refuted else JudgementVerdict.VALIDATED,
            checklist=final.checklist,
        )
        return final, checklist
    if isinstance(final, RefuteResponse):
        return final, []
    return None, []


def _resolve_kb_context(
    *,
    finding: CandidateFinding,
    vuln_class: VulnerabilityClass,
    artifact_root: str | None,
    kb_root_index_key: str | None,
) -> str:
    """Resolve the scan's KB references into validator context (cpc slice 3).

    The validator's independence boundary is untouched: the KB is first-party
    recon output about the CODEBASE (not finder reasoning), and the rendered
    records ride alongside the neutral claim — never inside <target_content>.
    Absent/unresolvable references return "" (inline behaviour unchanged).
    """
    if not kb_root_index_key or artifact_root is None:
        return ""
    probe_task = AgentTask(
        id="kb-probe",
        scan_id=finding.scan_id,
        role="hunt",
        task_name="validate-kb-probe",
        status="pending",
        created_at=datetime.now(UTC),
        kb_root_index_key=kb_root_index_key,
    )
    injector = KbContextInjectorPlugin(artifact_root=artifact_root)
    text = injector.inject_context(vuln_class, probe_task, "")
    return text or ""


def _has_demonstrated_crash(finding: CandidateFinding) -> bool:
    """True when the candidate carries a recorded crash — this class's proof.

    The crash record is written by the source that observed it: the deterministic
    fuzz sweep stamps ``crash_hash`` (plus signal/sanitizer) onto the candidate's
    metadata when a sandboxed run actually died. A candidate without such a record
    has only static evidence, and a memory-safety finding is never promoted on
    static reading alone.
    """
    return bool(str(finding.metadata.get("crash_hash") or "").strip())


def validate_impl(
    *,
    finding: CandidateFinding,
    repo_path: str,
    panel: dict[str, Any],
    client: Any,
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
    debater_client: Any | None = None,
    debater_tier: ModelTier | None = None,
    debater_limiter: Any | None = None,
    kb_root_index_key: str | None = None,
    checklist_enabled: bool = True,
    credibility_config: CredibilityConfig | None = None,
    db_path: str | None = None,
    replay_mode: bool = False,
) -> ValidationResult:
    """Core validate implementation — callable from the activity and from tests.

    Enforces the ADR-021 independence boundary: only ValidatorClaim fields
    reach the prompt; the full CandidateFinding is never serialised into any
    model message.

    KB consumption by reference (cpc slice 3): *kb_root_index_key* is the KB
    root-index reference recorded on the scan metadata; the kb_context injector
    resolves the referenced records and the rendered text composes WITH the
    neutral claim (and any later checklist expansion) — it never replaces it.

    ``checklist_enabled`` selects the adversarial negative-constraint checklist
    refuter (default). When False the validator falls back to the legacy binary
    refuter and records no checklist.
    """
    if budget_spec is None:
        budget_spec = BudgetSpec()

    # Build the claim — the ONLY permitted source of finding data for the prompt.
    # This enforces the independence boundary: no hunter reasoning/provider/trace.
    claim = validate_claim_from_finding(finding)

    kb_context = _resolve_kb_context(
        finding=finding,
        vuln_class=claim.vuln_class,
        artifact_root=artifact_root,
        kb_root_index_key=kb_root_index_key,
    )

    runner = ToolRunner(
        repo_root=Path(repo_path),
        role="validate",
        registry=load_registry(),
    )

    registry = get_registry()
    prompt = build_prompt(
        registry=registry,
        role="validate",
        name="validate",
        version=VALIDATE_PROMPT_VERSION,
        variables={
            "vuln_class": claim.vuln_class.value,
            "file": claim.file or "",
            "line_start": claim.line_start,
            "line_end": claim.line_end,
            "description": claim.description,
            "affected_code_snippet": claim.affected_code_snippet,
            "kb_context": kb_context,
        },
    )

    # Strip provenance header before passing to run_agent_loop
    _, system_prompt = strip_provenance_header(prompt.messages[0].content)
    initial_message = prompt.messages[1].content

    result = run_agent_loop(
        client=client,
        role="validate",
        agent_kind="validate",
        system_prompt=system_prompt,
        initial_user_message=initial_message,
        runner=runner,
        budget_spec=budget_spec,
        response_model=ValidateResponse,
        max_iterations=max_iterations,
        cost_per_iteration=cost_per_iteration,
        provider_policy=provider_policy,
        event_sink=event_sink,
        prompt_provenance=PromptProvenance.from_rendered(prompt),
        scan_id=finding.scan_id,
        turn_timeout_seconds=turn_timeout_seconds,
        stream_idle_timeout_seconds=stream_idle_timeout_seconds,
        max_output_tokens=max_output_tokens,
        limiter=limiter,
        agent_instance_id=compute_agent_instance_id("validate", finding.id),
        agent_log_store=LocalArtifactStore(artifact_root) if artifact_root else None,
        replay_mode=replay_mode,
    )

    if artifact_root is not None:
        persist_seed_prompt(
            artifact_root,
            rendered_messages=prompt.messages,
            invocations=client.invocations,
        )

    # Parse the ternary verdict from the loop result
    verdict: str = "needs_proof"
    reasons: list[str] = []
    if result.final_answer and isinstance(result.final_answer, ValidateResponse):
        raw_verdict = result.final_answer.verdict.lower().strip()
        if raw_verdict in {"validated", "rejected", "needs_proof"}:
            verdict = raw_verdict
        reasons = list(result.final_answer.reasons)

    # Compute cross_vendor_disagreement by comparing provider names (not model names).
    # Provider comparison is string equality; two different models from the same
    # provider do not constitute a disagreement.
    hunter_provider: str = finding.hunter_provider or ""
    validate_role_config = panel.get("validate")
    if validate_role_config is not None:
        validate_provider_val = validate_role_config.provider
        # RoleConfig.provider may be a Provider enum or a plain string
        validate_provider: str = (
            validate_provider_val.value
            if hasattr(validate_provider_val, "value")
            else str(validate_provider_val)
        )
    else:
        validate_provider = ""

    cross_vendor = bool(
        hunter_provider
        and validate_provider
        and hunter_provider.lower() != validate_provider.lower()
    )

    # Ensemble (design D3): the reasoner is always a tier; a debater tier, when
    # present, contributes an independent refute stance. Credibility is an ordinal
    # posterior over these judgements — never a bare boolean, never a silent drop.
    validate_cfg = panel.get("validate")
    reasoner_model = getattr(validate_cfg, "model", "") if validate_cfg is not None else ""
    ensemble: list[EnsembleJudgement] = [
        EnsembleJudgement(
            role="validate",
            tier=TierKind.REASONER.value,
            provider=validate_provider or Provider.MOCK.value,
            model=reasoner_model,
            verdict=verdict,
            refuted=None,
            model_invocation_id=_last_invocation_id(client),
        )
    ]
    credibility: CredibilityLevel | None = None
    recorded_checklist: list[ChecklistItem] = []
    corroborated = False
    cascade_step: str | None = None
    if debater_client is not None and debater_tier is not None:
        refute: RefuteResponse | None = None
        cascade_outcome: CascadeOutcome | None = None

        def _run_debater_for_cascade(_finding: CandidateFinding) -> bool | None:
            """Step-5 hook: run the real debater and stash its result.

            The cascade decides WHETHER to spend a model unit; this closure is
            what the unit buys. Its result is stashed so the verdict
            post-processing below runs on exactly the debater's own output.
            """
            nonlocal refute
            refute, checklist = _run_debater(
                finding=finding,
                claim=claim,
                repo_path=repo_path,
                debater_client=debater_client,
                debater_tier=debater_tier,
                max_iterations=max_iterations,
                budget_spec=budget_spec,
                cost_per_iteration=cost_per_iteration,
                event_sink=event_sink,
                turn_timeout_seconds=turn_timeout_seconds,
                stream_idle_timeout_seconds=stream_idle_timeout_seconds,
                max_output_tokens=max_output_tokens,
                limiter=debater_limiter,
                checklist_enabled=checklist_enabled,
                artifact_root=artifact_root,
                replay_mode=replay_mode,
            )
            recorded_checklist.extend(checklist)
            return None if refute is None else refute.refuted

        run_debater = True
        if credibility_config is not None:
            cascade_outcome = _run_cascade(
                finding=finding,
                config=credibility_config,
                db_path=db_path,
                debater=_run_debater_for_cascade,
            )
            corroborated = cascade_outcome.corroborated
            cascade_step = cascade_outcome.cascade_step.value
            # Only the step-5 outcome runs the paid debater. Every cheaper step
            # assigns its definitive CredibilityLevel directly, without ensemble
            # review and without spending a model unit.
            run_debater = cascade_outcome.cascade_step is CascadeStep.PAID_DEBATER

        if run_debater:
            if refute is None:
                # No cascade configured: run the debater exactly as before.
                _run_debater_for_cascade(finding)
            refuted = refute.refuted if refute is not None else False
            # Deterministic backstop (run-5): a mitigation_stretching FAIL whose
            # evidence names no real defensive primitive (e.g. cites only
            # `timeout`/`capture_output` on a shell=True sink) is downgraded to
            # unresolved so it cannot drive a rejection.
            recorded_checklist = sanitize_checklist_fails(recorded_checklist, repo_root=repo_path)
            # Default-false-positive stance: when the checklist refuter keeps the
            # default (undischarged / refuted), a reasoner "validated" verdict is not
            # promoted — it is retained as needs_proof, never silently dropped.
            if checklist_enabled and refuted:
                has_fail = any(i.outcome is ChecklistOutcome.FAIL for i in recorded_checklist)
                if has_fail and verdict != "rejected":
                    verdict = "rejected"
                    # The checklist drives the rejection — surface its reasons so the
                    # rejected verdict carries the code-backed explanation.
                    if refute is not None and refute.reasons:
                        reasons = list(refute.reasons)
                    ensemble[0] = ensemble[0].model_copy(update={"verdict": verdict})
                elif verdict == "validated":
                    verdict = "needs_proof"
                    ensemble[0] = ensemble[0].model_copy(update={"verdict": verdict})
            ensemble.append(
                EnsembleJudgement(
                    role="validate",
                    tier=TierKind.DEBATER.value,
                    provider=debater_tier.provider.value,
                    model=debater_tier.model,
                    verdict=(JudgementVerdict.REFUTED if refuted else JudgementVerdict.UNREFUTED),
                    refuted=refuted,
                    model_invocation_id=_last_invocation_id(debater_client),
                    credibility_prior=finding.credibility_prior,
                )
            )
            credibility = compute_credibility(ensemble)
        elif cascade_outcome is not None:
            # Resolved at a cheaper step: the cascade's level is definitive and
            # ``compute_credibility`` is not invoked at all.
            credibility = cascade_outcome.credibility

    # Memory safety is never proven by reading alone (memory-safety-class): a
    # static-only validation is retained as needs_proof; only a candidate that
    # carries a demonstrated crash may be promoted. The crash record lives on
    # the candidate's metadata, written by the source that observed it (the
    # deterministic fuzz sweep stores crash_hash/signal/sanitizer).
    if (
        verdict == "validated"
        and finding.vuln_class is VulnerabilityClass.MEMORY_SAFETY
        and not _has_demonstrated_crash(finding)
    ):
        verdict = "needs_proof"
        reasons = [
            *reasons,
            "Memory-safety findings are not proven by static reading alone; "
            "retained as needs_proof until a crash demonstrates the defect.",
        ]
        ensemble[0] = ensemble[0].model_copy(update={"verdict": verdict})

    return ValidationResult(
        id=str(uuid.uuid4()),
        candidate_finding_id=finding.id,
        scan_id=finding.scan_id,
        verdict=verdict,  # type: ignore[arg-type]  # narrowed by the guards above:
        # :364-366 only accept {"validated","rejected","needs_proof"} and :434-443
        # only ever assign Literal members; tightening ``verdict`` to the Literal is
        # ValidationResult-scope, not EnsembleJudgement-scope (cruft-purge §2.5
        # non-goals), so the ignore is justified, not dead.
        reasons=reasons,
        cross_vendor=cross_vendor,
        cross_vendor_disagreement=cross_vendor,
        credibility=credibility,
        ensemble=ensemble if debater_client is not None else [],
        checklist=recorded_checklist if debater_client is not None else [],
        corroborated=corroborated,
        cascade_step=cascade_step,
        created_at=datetime.now(UTC),
    )


@activity.defn(name="validate-candidate-finding")
def validate_activity(
    finding: CandidateFinding | dict[str, Any],
    repo_path: str,
    panel: dict[str, Any] | None = None,
    budget_cap_usd: float | None = None,
    panel_json: str | None = None,
    db_path: str | None = None,
    max_iterations: int = 20,
    scan_seed: int | None = None,
    artifact_root: str | None = None,
    kb_root_index_key: str | None = None,
    credibility_config_json: str | None = None,
    replay_mode: bool = False,
) -> dict[str, Any]:
    """Temporal activity: adversarial review of a single CandidateFinding.

    Returns a ValidationResult dict (JSON-serialisable at the Temporal boundary).

    *panel_json*, if provided, is a serialised ``RoleConfig`` for the validate role
    and takes priority over *panel*.  When provider is MOCK the existing mock client
    is used unchanged; when provider is LITELLM a real ``LiteLLMModelClient`` is built
    and the ``provider_policy`` is threaded through the agent loop.

    *credibility_config_json*, when provided, is the serialised ``[credibility]``
    section: it enables the write-time tier discounting and the cost-ordered
    corroboration cascade. Absent, the activity takes the pre-change path.
    """
    stop_heartbeat = threading.Event()
    _ctx = contextvars.copy_context()

    def _heartbeat_loop() -> None:
        while not stop_heartbeat.wait(timeout=30):
            with suppress(Exception):
                _ctx.run(activity.heartbeat)

    heartbeat_thread = threading.Thread(target=_heartbeat_loop, daemon=True)
    heartbeat_thread.start()

    try:
        return _validate_activity_impl(
            finding,
            repo_path,
            panel,
            budget_cap_usd,
            panel_json,
            db_path,
            max_iterations,
            scan_seed,
            artifact_root,
            kb_root_index_key,
            credibility_config_json,
            replay_mode,
        )
    finally:
        stop_heartbeat.set()
        heartbeat_thread.join(timeout=5)


def _checklist_flag() -> bool:
    """Read the checklist feature flag from settings (env-overridable)."""
    from quarry.config import QuarrySettings

    return QuarrySettings().validate_checklist_enabled


def _validate_activity_impl(
    finding: CandidateFinding | dict[str, Any],
    repo_path: str,
    panel: dict[str, Any] | None,
    budget_cap_usd: float | None,
    panel_json: str | None,
    db_path: str | None = None,
    max_iterations: int = 20,
    scan_seed: int | None = None,
    artifact_root: str | None = None,
    kb_root_index_key: str | None = None,
    credibility_config_json: str | None = None,
    replay_mode: bool = False,
) -> dict[str, Any]:
    if isinstance(finding, dict):
        finding = CandidateFinding.model_validate(finding)

    credibility_config: CredibilityConfig | None = (
        CredibilityConfig.model_validate_json(credibility_config_json)
        if credibility_config_json is not None
        else None
    )

    active_panel: dict[str, Any] = panel if panel is not None else dict(DEFAULT_PANEL)
    budget_spec = BudgetSpec(max_cost_usd=budget_cap_usd)

    if panel_json is not None:
        role_cfg = RoleConfig.model_validate_json(panel_json)
    else:
        role_cfg = DEFAULT_PANEL["validate"]

    if role_cfg.provider == Provider.MOCK:
        client: Any = MockModelClient(default=ValidateResponse())
        policy: ProviderPolicy | None = None
        limiter: Any | None = None
    else:
        client = build_model_client(role_cfg.provider, seed=scan_seed)
        policy = ProviderPolicy(provider=role_cfg.provider.value, model=role_cfg.model)
        limiter = get_limiter(role_cfg.provider.value, "validate", role_cfg.rpm)

    # Resolve an optional debater tier (design D1/D2). A single-model validate role
    # has no debater tier, so the ensemble collapses to a single reasoner pass.
    debater_tier = resolve_tier(role_cfg, TierKind.DEBATER)
    debater_client: Any | None = None
    debater_limiter: Any | None = None
    if debater_tier is not None:
        if debater_tier.provider == Provider.MOCK:
            debater_client = MockModelClient(default=RefuteResponse())
        else:
            debater_client = build_model_client(debater_tier.provider, seed=scan_seed)
            debater_limiter = get_limiter(debater_tier.provider.value, "validate", debater_tier.rpm)

    result = validate_impl(
        finding=finding,
        repo_path=repo_path,
        panel=active_panel,
        client=client,
        max_iterations=max_iterations,
        budget_spec=budget_spec,
        provider_policy=policy,
        kb_root_index_key=kb_root_index_key,
        event_sink=make_event_sink(db_path, finding.scan_id),
        turn_timeout_seconds=role_cfg.turn_timeout_seconds,
        stream_idle_timeout_seconds=role_cfg.stream_idle_timeout_seconds,
        max_output_tokens=role_cfg.max_output_tokens,
        limiter=limiter,
        artifact_root=artifact_root,
        debater_client=debater_client,
        debater_tier=debater_tier,
        debater_limiter=debater_limiter,
        checklist_enabled=_checklist_flag(),
        credibility_config=credibility_config,
        db_path=db_path,
        replay_mode=replay_mode,
    )

    # Cascade provenance (credibility-economics task 8.2): record the step that
    # resolved the finding and the definitive CredibilityLevel it assigned, so
    # the discount decision is auditable after the run.
    if result.cascade_step is not None:
        cascade_sink = make_event_sink(db_path, finding.scan_id)
        if cascade_sink is not None:
            cascade_sink(
                "finding.cascade",
                {
                    "finding_id": finding.id,
                    "cascade_step": result.cascade_step,
                    "credibility": (
                        result.credibility.value if result.credibility is not None else ""
                    ),
                    "corroborated": str(result.corroborated).lower(),
                    "credibility_prior": str(finding.credibility_prior),
                },
            )

    if debater_client is not None:
        persist_model_invocations(db_path, finding.scan_id, debater_client)

    persist_model_invocations(db_path, finding.scan_id, client)

    return result.model_dump(mode="json")
