# Design: Split the six overlong main-spec requirements

## Decisions

- **Split granularity.** One replacement requirement per distinct property / obligation
  cluster in the original prose. Bodies stay under the ~500-character limit (longest is
  411). Enumerations, examples, and edge cases move into `#### Scenario:` blocks, which
  are exempt from the length check.
- **Verbatim policy.** Original sentences are preserved word-for-word. The only body edits
  are three clarifications of a pronoun whose antecedent lived in a sibling paragraph and
  would dangle once the paragraphs become separate requirements. None changes meaning:
  - coverage-loop-early-stop, "Yield stop is additive to the existing stop criteria":
    "This criterion" -> "The finding-yield stop criterion".
  - loop-invocation-provenance, "Provenance is constant and stamped on every turn":
    "These values" -> "The per-part provenance values".
  - loop-invocation-provenance, "Provenance is supplied by the activity, not recomputed":
    "this provenance" -> "the per-part provenance".
- **Scenario placement.** Every existing scenario is carried verbatim (bold
  `- **WHEN**` / `- **THEN**` keys) under the replacement requirement that keeps its
  subject. New scenarios only carry a moved clause or give a testable case to an
  obligation that had none; they add no new obligation.
- **No MODIFIED blocks.** No neighbouring requirement or active change cites an old
  header in a way the fold makes false; the descriptive concept references remain true
  (see the proposal's sweep). Residual source/test docstring references are reported as
  deviations, not edited, because this change is spec-only.
- **Attribution preserved.** The agent-harness repair rationale naming Qwen, DeepSeek,
  Kimi via Chutes is kept verbatim in the replacement body, per the store's rules.

## Obligation ledger

Each clause of the removed requirement, and the replacement requirement body or scenario
that carries it. Nothing is added; nothing is dropped.

### adversarial-validation — Negative-constraint checklist verdict
- "evaluate each candidate against a fixed, itemized catalogue of false-positive
  constraints" -> body, *Fixed catalogue of false-positive constraints*.
- "including at least: [six-item constraint list]" -> scenario *Catalogue includes the
  minimum constraint set* (THEN carries the list verbatim).
- "verdict SHALL be recorded as a checklist with one outcome per constraint" -> body,
  *Checklist verdict records one outcome per constraint*.
- Scenarios carried: *Nonexistent cited location fails coherence*, *Unreached sink fails
  trust-boundary tracing* -> under *Checklist verdict records one outcome per constraint*.

### agent-harness — Malformed output is repaired, not crashed
- "re-prompt for repair up to a bounded number of retries that do NOT consume the
  iteration budget" and "stop with `schema_rejected` on exhaustion" -> body, *Malformed
  model output is repaired within bounded retries*.
- repair-path rationale (open models via OpenAI-compatible endpoints emit prose-wrapped /
  truncated JSON) -> same body, kept verbatim.
- "non-parse provider failure (timeout, error) SHALL burn an iteration with corrective
  feedback rather than crashing the activity" -> body, *Non-parse provider failures burn
  an iteration*, plus scenario *Provider failure burns an iteration, not the activity*.
- Scenarios carried: *Prose-wrapped JSON is repaired*, *Repair exhaustion stops cleanly*
  -> under *Malformed model output is repaired within bounded retries*.

### agentic-dynamic-validation — Agentic corroboration of a candidate against the live target
- "agent in the `dynamic_validate` role SHALL corroborate a validated candidate ... by
  driving the `http_request` tool inside `run_agent_loop`" and "emit a live verdict
  (corroborated / not-corroborated / inconclusive) derived from the observed responses" ->
  body, *Live corroboration of validated candidates*.
- "prompted by a per-vulnerability-class dynamic-validation template (keyed by
  `vuln_class`, mirroring the hunt prompt family) ... available for every agentic class
  rather than a hand-coded subset" -> body, *Per-class dynamic-validation prompting*.
- Scenarios carried: *A live-corroborated candidate is marked corroborated*, *A candidate
  the live target refutes is not corroborated* -> under *Live corroboration of validated
  candidates*; *Per-class prompt selection* -> under *Per-class dynamic-validation prompting*.

### coverage-loop-early-stop — Rising-bar finding-yield stop criterion
- stop when a round's new distinct findings fall below a rising yield bar -> body,
  *Finding-yield plateau stops the coverage loop*.
- new distinct findings measured as the deduplicated-count delta (`root_cause_key`
  clusters, full-set dedup each round) -> body, *Round yield is measured as the
  deduplicated-finding delta*, plus scenario *Round yield equals the deduplicated-count delta*.
- `bar = max(1, ceil(f * C_prev))` with `f = coverage_yield_threshold` -> body, *Yield bar
  rises with the accumulated finding count*.
- additive criterion; budget / task-side convergence / round cap still stop regardless ->
  body, *Yield stop is additive to the existing stop criteria*, plus scenario *Existing
  stop criteria still stop the loop*.
- Scenarios carried: *Round yield below the rising bar stops the loop*, *Round yield at or
  above the rising bar continues the loop* -> under *Finding-yield plateau stops the
  coverage loop*; *Bar floor grants early-round grace* -> under *Yield bar rises with the
  accumulated finding count*.

### loop-invocation-provenance — Loop invocations carry per-part provenance hashes
- carry ADR-019 per-part provenance (`template_sha256`, `system_prompt_hash`,
  `developer_prompt_hash` when present, `user_prompt_hash`, `evidence_hashes`, template
  id/version) -> body, *Loop invocations carry rendered-prompt provenance*.
- values constant for the loop's lifetime, stamped on every turn's request -> body,
  *Provenance is constant and stamped on every turn*.
- activity supplies provenance from the `RenderedPrompt` via `build_prompt`; loop SHALL
  NOT recompute hashes -> body, *Provenance is supplied by the activity, not recomputed*,
  plus scenario *Activity supplies provenance from the rendered prompt*.
- Scenarios carried: *Loop invocation records the rendered prompt's per-part hashes* ->
  under *Loop invocations carry rendered-prompt provenance*; *Provenance is verifiable* ->
  under *Provenance is constant and stamped on every turn*.

### scan-prompt-persistence — A full scan persists the seed prompt of each agentic task
- persist each task's seed rendered prompt as a `MODEL_PROMPT` artifact exactly once under
  a byte-storing retention mode; seed = system + initial user message from `build_prompt`;
  byte-storing modes `redacted_prompts` / `full_prompts_local_only`; link the `ArtifactRef`
  to the task's seed `ModelInvocation.prompt_ref` -> body, *Byte-storing scans persist and
  link each task's seed prompt*.
- store via the existing `store_prompt` helper, honoring the retention table and the
  fail-closed backend guard -> body, *Prompt storage uses the guarded store_prompt helper*,
  plus scenario *Storage honors retention and the backend guard*.
- Scenarios carried: *Redacted-mode scan links a MODEL_PROMPT artifact per task*, *Default
  metadata_only scan stores no prompt bytes* -> under *Byte-storing scans persist and link
  each task's seed prompt*.

## Verification

- `npx -y @fission-ai/openspec@2.2.0 validate overlong-requirement-split --strict` — valid,
  no failures, no warnings.
- REMOVED blocks rebuilt from `git show main:openspec/specs/<capability>/spec.md` are
  byte-identical to the delta's REMOVED section for all six.
- Fold proven in a scratch copy of the store: archived through the CLI, each folded spec
  compared with main (new headers present word-for-word, old header gone, every other
  requirement byte-identical), and `validate --specs --strict` clean.