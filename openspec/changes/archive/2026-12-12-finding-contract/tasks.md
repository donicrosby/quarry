# Tasks: finding-contract

## 1. Schema: `SeverityRationale` model + fields

- [x] 1.1 Write failing tests for `SeverityRationale` model: valid construction, missing `impact` raises `ValidationError`, evidence pointers are valid indices, `legacy` flag default `false`, `model_omitted` flag default `false`; verify fail (Red) — reconciled: tests/unit/test_finding_contract.py severity-rationale tests (requires_impact, defaults, evidence_refs); 26 passed
- [x] 1.2 Implement `SeverityRationale` in `src/quarry/schemas.py` (three required text slots, optional `evidence_refs` list, `legacy` bool, `model_omitted` bool); verify 1.1 passes (Green) — reconciled: schemas.py:870 SeverityRationale — 3 slots, evidence_refs, legacy, model_omitted
- [x] 1.3 Write failing tests for `CandidateFinding.severity_rationale` as required field: explicit `severity_rationale=null` raises `ValidationError`, serialization round-trips it, JSON deserialization of a pre-contract payload (no `severity_rationale` key) defaults to legacy rationale; verify fail — reconciled: test_candidate_finding_explicit_null_rationale_is_rejected, round-trip and pre-contract-backfill tests passed
- [x] 1.4 Add `severity_rationale: SeverityRationale` field on `CandidateFinding` with a `@model_validator(mode="before")` backfill that sets a legacy-flagged default when the key is absent from raw input; verify 1.3 passes — reconciled: schemas.py:957 field + _backfill_severity_rationale before-validator on CandidateFinding
- [x] 1.5 Write failing tests for `FinalFinding.severity_rationale`: field is present and non-optional, serialization round-trips, legacy backfill works; verify fail — reconciled: test_final_finding_round_trips_severity_rationale, test_pre_contract_final_payload_backfills_legacy_rationale passed
- [x] 1.6 Add `severity_rationale` field on `FinalFinding` with same legacy backfill pattern; verify 1.5 passes — reconciled: schemas.py:1071 FinalFinding.severity_rationale + before-validator legacy backfill

## 2. Hunt parser: extract rationale from model output

- [x] 2.1 Write failing tests for `_parse_finding` with model output that includes `severity_rationale` sub-object (`impact`/`exploitability`/`reachability`): parser extracts and populates the field with `model_omitted=false`; verify fail — reconciled: test_parse_finding_maps_model_rationale_directly passed; model_omitted False asserted
- [x] 2.2 Extend `_parse_finding` in `src/quarry_activities/hunt.py` to read `raw.get("severity_rationale", {})` and construct a `SeverityRationale`; verify 2.1 passes — reconciled: hunt.py:99 _parse_severity_rationale, wired into _parse_finding at hunt.py:209
- [x] 2.3 Write failing tests for `_parse_finding` with model output that omits `severity_rationale`: parser still produces a valid `CandidateFinding` with `model_omitted=true` and each slot set to the disclosure text; verify fail — reconciled: test_parse_finding_flags_model_omitted_rationale and partial-omission/index tests passed
- [x] 2.4 Implement the `model_omitted` fallback path in `_parse_finding`; verify 2.3 passes — reconciled: hunt.py:107-131 omitted path fills disclosure text, model_omitted=True

## 3. Promotion: carry rationale to `FinalFinding`

- [x] 3.1 Write failing tests for `promote_to_final_finding_metadata` (or the workflow-level promotion logic) asserting that `severity_rationale` is copied from `CandidateFinding` to `FinalFinding` verbatim; verify fail — reconciled: test_static_promotion_copies_rationale_verbatim, dynamic and diff-scan promotion tests passed
- [x] 3.2 Implement rationale propagation in the promotion path (workflow-level `build_final_finding` or equivalent — grep for `FinalFinding(` construction sites); verify 3.1 passes — reconciled: promotion_stage.py:122,194 and diff_scan.py:400 copy candidate.severity_rationale

## 4. Report: render structured severity sections

- [x] 4.1 Write failing tests for `_render_markdown_report_impl` with a `FinalFinding` carrying a populated `severity_rationale`: output includes "Impact", "Exploitability", and "Reachability" subsections; verify fail — reconciled: test_report_renders_structured_severity_sections passed; Impact/Exploitability/Reachability + link
- [x] 4.2 Update the report template in `src/quarry_activities/reporting.py` (`REPORT_TEMPLATE`) to render rationale sections for each final finding, with evidence pointers as links; verify 4.1 passes — reconciled: reporting.py REPORT_TEMPLATE renders the three sections via _rationale_views
- [x] 4.3 Write failing tests for report rendering with a `legacy` finding and a `model_omitted` finding: each renders the appropriate disclosure text rather than fabricating plausible rationale; verify fail — reconciled: test_report_renders_legacy_disclosure_without_fabrication and model_omitted test passed
- [x] 4.4 Implement the disclosure-rendering branches in the template; verify 4.3 passes — reconciled: disclosure text is carried in the slots; reporting.py _rationale_views renders it verbatim, no branch

## 5. `ValidatorClaim` boundary: exclude rationale

- [x] 5.1 Write failing tests asserting that `ValidatorClaim` constructed from a `CandidateFinding` does NOT include `severity_rationale` (ADR-021: the validator must not see the hunter's severity justification); verify fail — reconciled: test_validator_claim_excludes_severity_rationale passed; canary absent from claim dump
- [x] 5.2 Verify that the existing `ValidatorClaim` construction path already excludes it (the field was added after the claim was defined, so it may already be excluded by construction); if it leaks through, add an explicit exclusion; verify 5.1 passes — reconciled: schemas.py:1865 ValidatorClaim has no rationale field; validate_claim_from_finding copies claim fields only

## 6. Golden fixture + integration

- [x] 6.1 Update all golden report fixtures (`tests/golden/report_*.md`) to reflect the new severity rationale sections (legacy disclosure for existing fixtures, populated sections for any fixture that exercises the new path) — reconciled: tests/golden/test_idor_report.py legacy-disclosure golden added; repo has no report_*.md fixtures
- [x] 6.2 Run full unit suite (`uv run pytest tests/unit -q -n 4`) and confirm no regressions — reconciled: 2974 passed, 8 skipped; 1 load-flake in test_redaction_pem passes alone
- [x] 6.3 Run lint + typecheck (`uv run ruff check . && uv run pyright`) clean — reconciled: uv run ruff check . clean; uv run pyright 0 errors, 0 warnings
- [x] 6.4 `npx openspec validate finding-contract --strict` clean; tick all boxes in the landing commit — reconciled: npx @fission-ai/openspec@2.2.0 validate finding-contract --strict: valid; boxes ticked here

## 7. (Follow-on) Prompt template updates

- [ ] 7.1 Add `severity_rationale` output schema to each hunt class prompt (`prompts/hunt/*.j2`) as an ADDITIONAL task — this is a prompt-registry change, not a schema change, and is tracked separately. The schema + parser work above is complete and independent of prompt updates. — NOT DONE: deferred follow-on: prompt-registry change tracked separately; no hunt prompt carries the schema

## Execution order

1 → 2 → 3 → 4 → 5 → 6. Task 7 is a follow-on that unblocks only after 1-6 land. 1.1-1.6 are the critical path — everything else depends on the schema being defined.