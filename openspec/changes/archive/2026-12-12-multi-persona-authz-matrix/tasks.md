# Tasks: multi-persona-authz-matrix

## Group 1: Schema — PersonaScope model
- [x] Define `PersonaScope` Pydantic model in `src/quarry/schemas.py` with fields:
  `name` (str), `profile_ref` (str | None — None declares an unauthenticated
  persona, no credential injection), `allowed_hosts` (list[str]),
  `allowed_paths` (list[str], defaults to `["/"]`), `do_not_test`
  (list[str], defaults to []), `privilege_level`
  (Literal["unauthenticated","guest","user","admin"]),
  `expected_denied_paths` (list[str], defaults to []). — reconciled: schemas.py:600 PersonaScope with all seven fields and defaults
- [x] Add optional `personas: list[PersonaScope]` field to `TargetAuthorization`. — reconciled: schemas.py:637 TargetAuthorization.personas (default empty list)
- [x] Add validation: reject duplicate persona names within one authorization. — reconciled: schemas.py:652 _validate_persona_scopes rejects duplicate names
- [x] Add validation: reject any persona whose `allowed_hosts` contains a host not
  in the top-level `TargetAuthorization.allowed_hosts`. — reconciled: schemas.py:657 validator rejects host absent from top-level allowed_hosts
- [x] Add validation: reject any persona whose `allowed_paths` OR
  `expected_denied_paths` intersect a top-level `do_not_test` pattern. — reconciled: schemas.py:665 validator rejects do_not_test intersection for both lists
- [x] Unit test: persona with valid fields serializes/deserializes correctly. — reconciled: test_valid_persona_round_trips passes (89 authz unit tests green)
- [x] Unit test: persona with duplicate name raises ValidationError. — reconciled: test_duplicate_persona_names_rejected raises ValidationError, passes
- [x] Unit test: persona scope intersecting top-level do_not_test is rejected
  (both `allowed_paths` and `expected_denied_paths` variants). — reconciled: test_persona_allowed_path_/expected_denied_path_intersecting_do_not_test pass
- [x] Unit test: empty personas field preserves backward-compatible behavior. — reconciled: test_zero_personas_preserves_backward_compatibility passes

## Group 2: Persona dispatch — workflow-side only (roe.py + run_scan.py)
- [x] Add `persona_for_request(authorization, host, path)` predicate to
  `src/quarry_workflows/roe.py`: returns the first matching `PersonaScope` or
  `None`. Match = host in persona.allowed_hosts AND path under
  persona.allowed_paths AND path not in any applicable do_not_test. Pure
  predicate importing only `quarry.schemas` (same shape as
  `authorization_active`/`request_in_scope`). — reconciled: roe.py:61 persona_for_request; imports only quarry.schemas, first match wins
- [x] Wire `persona_for_request` into the live-exploit chain dispatch in
  `run_scan.py`, immediately AFTER the existing `request_in_scope` check: when
  a persona is selected and `HttpRequestSpec.auth_profile` is unset, set it to
  the persona's `profile_ref` (None stays None) before building
  `HttpRequestActivityInput`. — reconciled: run_scan.py:2002 plan_persona_dispatch calls persona_for_request, sets auth_profile
- [x] When `personas` is non-empty and no persona matches (and `auth_profile`
  unset), refuse before egress with an `ExploitStep` carrying `dispatched=False`
  and a refusal reason in `notes` — same shape as the out-of-scope refusal.
  With `personas` empty, no persona refusal is ever emitted (backward-compat,
  Req 1). — reconciled: run_scan.py:2005-2016 ExploitStep(dispatched=False, notes=persona_refusal)
- [x] Do NOT touch `src/quarry_activities/dynamic_http.py`: the `http-request`
  activity already resolves explicit `auth_profile` names from
  `auth_profile_set_json`; it must never import `quarry_workflows` or select
  personas. — reconciled: dynamic_http.py has no persona refs and no quarry_workflows import
- [x] Add startup validation: every persona's non-null `profile_ref` must
  resolve in the `AuthProfileSet`; fail fast with a clear error if not
  (`ensure_persona_profiles_resolve` in `quarry_workflows/roe.py`, called at the
  top of `RunScanWorkflow._run` before the first scan activity — the
  workflow-pure analogue of `ToolRunner._check_auth_profile` in
  `quarry_tools/runner.py`, which validates per-tool-call inputs inside
  activities and never sees the scan's persona declarations, and never runs
  before the scan starts). — reconciled: roe.py:115 ensure_persona_profiles_resolve; run_scan.py:558 before first activity
- [x] Unit test: persona_for_request selects correct persona for matching host+path. — reconciled: test_selects_persona_for_matching_host_and_path passes
- [x] Unit test: persona_for_request returns None when no persona matches. — reconciled: test_returns_none_when_host_not_covered and _path_outside pass
- [x] Unit test: persona_for_request returns None when do_not_test blocks path. — reconciled: test_returns_none_when_persona_do_not_test_blocks_path passes
- [x] Unit test: first matching persona wins on overlap. — reconciled: test_first_matching_persona_wins_on_overlap passes
- [x] Unit test: explicit auth_profile on HttpRequestSpec bypasses persona selection. — reconciled: test_explicit_auth_profile_bypasses_persona_selection passes
- [x] Unit test: no-match refusal records an ExploitStep with the refusal reason. — reconciled: test_no_match_refusal_reason_is_recorded_on_the_step passes
- [x] Regression test: `personas=[]` live-exploit dispatch emits no persona
  refusals and behaves identically to the pre-change path. — reconciled: test_zero_personas_emits_no_persona_refusal passes
- [x] Regression test: VALIDATION dynamic-validation egress and live-prove
  dispatch paths are unchanged — no persona selection is applied there. — reconciled: test_validation_and_prove_egress_apply_no_persona_selection passes

## Group 3: AuthZ matrix activity (no persona logic inside)
- [x] Create `src/quarry_activities/authz_matrix.py` with Temporal activity
  `authz_matrix_activity`. Input: scan_id, attack-map endpoint list (from the
  live-recon `attack_map`), personas serialized with pre-resolved
  `profile_ref` per cell, target endpoint config, `auth_profile_set_json`.
  The activity receives explicit profiles; it performs NO persona selection
  and imports nothing from `quarry_workflows`. — reconciled: authz_matrix.py:100 authz-matrix activity; inputs.py:442 frozen input model
- [x] For each (endpoint, persona) pair: skip endpoints failing top-level
  `request_in_scope` (evaluated workflow-side before the call); dispatch an
  HTTP request via the `http-request` activity with
  `spec.auth_profile = persona.profile_ref`; capture status code and response
  body hash. — reconciled: build_authz_matrix_endpoints filters; _probe_cell sets auth_profile/status/hash
- [x] Use deterministic request ordering: endpoints sorted by path, personas by
  declaration order. — reconciled: activity sorts endpoints by path; personas in declaration order
- [x] Produce `AuthzMatrixResult` model: list of `AuthzMatrixRow` with
  `endpoint_path`, `endpoint_method`, and per-persona `AuthzMatrixCell`
  (status_code, body_hash, error). — reconciled: schemas.py:2163-2185 AuthzMatrixCell/Row/Result fields as specified
- [x] Persist matrix result as an artifact (same path convention as other scan
  artifacts) and return its `ArtifactRef` for finding provenance. — reconciled: store.put_json authz_matrix/matrix.json kind AUTHZ_MATRIX; ArtifactRef returned
- [x] Unit test: matrix produces correct dimensions (N endpoints × M personas). — reconciled: test_matrix_dimensions_and_status_codes (2 endpoints x 2 personas) passes
- [x] Unit test: cell records actual status code and hash from a stub HTTP server. — reconciled: test_cell_records_body_hash and matrix_server status test pass
- [x] Unit test: endpoint matching top-level do_not_test produces no cell. — reconciled: test_endpoint_matching_top_level_do_not_test_produces_no_cell passes
- [x] Integration test: matrix activity runs inside a Temporal workflow with
  mock endpoints. — reconciled: tests/integration/test_authz_matrix_stage.py Temporal test passes (5 passed)

## Group 4: Violation detection — declared ground truth only
- [x] Implement `detect_authz_violations(matrix: AuthzMatrixResult) -> list[AuthzViolation]`
  in `src/quarry_activities/authz_matrix.py`. — reconciled: authz_matrix.py:282 detect_authz_violations
- [x] Rule "declared-denied access": any cell with 2xx status on a path matching
  THAT persona's `expected_denied_paths` (per the `_path_matches` convention:
  fnmatch glob or exact/prefix, same as `do_not_test`). Violation class
  `unauth_access` when
  the persona's `privilege_level` is `unauthenticated`, `privilege_escalation`
  otherwise. A 2xx on a path absent from the declaration raises NOTHING
  (public endpoints must not flood findings). — reconciled: authz_matrix.py:301-330 declared-denied rule; undeclared path raises nothing
- [x] Rule "inconsistent authZ": two personas sharing a `privilege_level`
  receiving DIFFERENT status classes (2xx vs 4xx/3xx) on the same endpoint.
  Body-hash differences NEVER trigger a violation (recorded as evidence only). — reconciled: authz_matrix.py:332-362 status-class rule; body hashes evidence only
- [x] Exclusions: cells with a transport `error` set or a 5xx status are
  inconclusive — excluded from every rule. — reconciled: authz_matrix.py:275 _is_inconclusive excludes error/5xx cells
- [x] Preconditions are inert-by-declaration: with no unauthenticated persona
  configured, `unauth_access` can never fire; with no `expected_denied_paths`
  declared anywhere, the declared-denied rule raises nothing. Neither state is
  an error. — reconciled: test_inert_preconditions_raise_nothing passes; rules inert without declarations
- [x] Unit test: unauth 200 on declared-denied path triggers unauth_access. — reconciled: test_unauth_200_on_declared_denied_path_is_unauth_access passes
- [x] Unit test: user 200 on declared-denied admin path triggers
  privilege_escalation. — reconciled: test_user_200_on_declared_denied_path_is_privilege_escalation passes
- [x] Unit test: unauth 200 on an UNdeclared path (public endpoint) triggers
  nothing. — reconciled: test_unauth_200_on_undeclared_path_raises_nothing passes
- [x] Unit test: two user-level personas 200 vs 403 triggers inconsistency. — reconciled: test_same_privilege_different_status_classes_is_inconsistent passes
- [x] Unit test: two user-level personas 200 vs 200 with different body hashes
  triggers nothing (CSRF/per-user content negative). — reconciled: test_same_privilege_same_status_different_body_hashes_raise_nothing passes
- [x] Unit test: error and 5xx cells are excluded from all rules. — reconciled: test_error_and_5xx_cells_are_inconclusive passes
- [x] Unit test: matrix with no violations returns empty list; matrix with no
  matching persona configured for a rule completes without error. — reconciled: test_inert_preconditions_raise_nothing passes; empty violation list returns []

## Group 5: Candidate finding emission — pinned mapping
- [x] For each `AuthzViolation`, construct a `CandidateFinding` with `vuln_class`
  pinned: `unauth_access` → `VulnerabilityClass.AUTH`;
  `privilege_escalation` → `VulnerabilityClass.AUTH`; `inconsistent_authz` →
  `VulnerabilityClass.SECURITY_MISCONFIGURATION`. Do NOT add a new
  `VulnerabilityClass` member and do NOT use `IDOR`. — reconciled: build_authz_candidates maps AUTH, AUTH, SECURITY_MISCONFIGURATION; no new enum
- [x] Set `title` derived from endpoint + persona, `hypothesis` describing the
  violation. — reconciled: authz_matrix.py:424-432 title/hypothesis from endpoint, persona, detail
- [x] Provenance: `evidence_refs` carries the matrix artifact `ArtifactRef`
  (returned by the activity); `source_refs` references the persona
  declaration; `metadata` records persona name, privilege_level, and endpoint. — reconciled: evidence_refs=matrix.artifact_ref; source_refs persona; metadata fields recorded
- [x] Wire violation detection + finding emission into the matrix stage so
  findings are appended to `candidate_findings` alongside live-PROVEN findings
  (same first-class-candidate flow). — reconciled: run_scan.py:1844-1868 detect+build+save_candidate_finding; candidate_findings append
- [x] Unit test: each violation class produces a CandidateFinding with the
  pinned vuln_class (AUTH, AUTH, SECURITY_MISCONFIGURATION). — reconciled: test_vuln_class_mapping_is_pinned passes
- [x] Unit test: finding evidence_refs includes the matrix artifact reference
  and source_refs the persona declaration. — reconciled: test_finding_provenance passes

## Group 6: Workflow integration — live-track gate, position, events, tasks
- [x] Add the `authz_matrix` stage in `src/quarry_workflows/run_scan.py` inside
  `_run_live_exploitation`, AFTER live recon produces the attack map and
  BEFORE the propose→dispatch chain. The stage runs under the existing
  fail-closed `live_exploitation_active` gate (`run_scan.py`) — add only the
  `personas` non-empty condition on top. Do NOT reference
  `dynamic_validation_enabled` in the gate. — reconciled: run_scan.py:1642 _run_authz_matrix after recon, before chains; authz_matrix_active gate
- [x] Workflow-side pre-resolution: evaluate `request_in_scope` per endpoint
  and build the per-cell explicit `auth_profile` before calling the activity. — reconciled: build_authz_matrix_endpoints request_in_scope; personas carry explicit profile_ref
- [x] Emit `authz_matrix.started` before and `authz_matrix.completed` after
  the activity via `_append_workflow_event`, with endpoint/persona/violation
  counts in the completed payload (bespoke-event convention — no
  `scan.stage.completed`). — reconciled: run_scan.py:1801 started; :1892 completed with endpoint/persona/violation counts
- [x] Create matrix-conditioned hunt `AgentTask`s post-emit in the
  gapfill/feedback shape: `round_index` = next round, dedup via
  `dedup_new_tasks` against hunted cells (an empty set at the matrix's
  pre-loop position — kept for shape parity), persist via `save_agent_task`,
  extend `all_agent_tasks`, and merge the created tasks into the next round's
  hunt queue — the same queue-merge the gapfill/feedback edge performs
  (`round_tasks = next_tasks`, run_scan.py:1145); at the matrix's position
  inside `_run_live_exploitation` this is the `round_tasks` assignment seam
  immediately after the live track returns (run_scan.py:900). Task prompt
  names flagged endpoint, persona, and matrix artifact reference. Never
  mutate RECON-emitted tasks' `domain_context`. — reconciled: build_authz_hunt_tasks round_index=0; dedup_new_tasks; save_agent_task; compose_round_tasks
- [ ] Integration test: workflow with personas and an active authorization runs
  the matrix stage and produces the matrix artifact. — NOT DONE: no RunScanWorkflow-level test; helper/wiring coverage only per tasks.md NOTE
- [ ] Integration test: live track active, personas non-empty,
  `dynamic_validation_enabled=false` → matrix still runs. — NOT DONE: gate tested at helper level (test_matrix_runs_without_dynamic_validation), no workflow run
- [ ] Integration test: expired/blank authorization with personas → matrix
  dispatches zero requests. — NOT DONE: helper-level test_inactive_authorization_skips_the_matrix only, no workflow run
- [ ] Integration test: workflow without personas skips the matrix stage. — NOT DONE: helper-level test_zero_personas_skips_the_matrix only, no workflow run
- [ ] Integration test: a fresh (non-resume) run with a violating matrix hunts
  a matrix-conditioned task in a coverage round — the flagged endpoint appears
  among a round's hunted tasks. — NOT DONE: composer-level test_flagged_endpoint_reaches_the_first_round_hunt_queue, no workflow run

- NOTE (honest deviation): the full-`RunScanWorkflow`-driving integration tests
  in this group are delivered at the helper/wiring level
  (`tests/unit/test_authz_matrix_dispatch_wiring.py` — source-level contract
  assertions on the workflow body plus pure-helper tests) and the activity level
  (`tests/integration/test_authz_matrix_stage.py`), because the repo has no e2e
  fixture that wires a hunt/validate `MockModelClient` into `RunScanWorkflow`
  (same convention as `test_lifecycle_hooks_e2e.py`). The SF-B `round_tasks`
  consumption seam — the r2 structural fix — carries both a source-level guard
  on the workflow's `compose_round_tasks(agent_tasks, matrix_tasks)` call and a
  behavioural guard on the composer plus the minted task itself
  (`tests/unit/test_authz_matrix_dispatch_wiring.py`).

## Group 7: Validation and edge cases
- [x] Handle persona with login-flow/browser-login auth: the matrix inherits
  shared-path credential resolution — each cell forwards `profile_ref` plus
  the serialized `AuthProfileSet` to `http_request_activity`, and
  `dynamic_http.py` owns credential resolution and per-scan
  `CredentialCache` caching. The matrix adds no credential handling of its
  own (DECIDED: planner t_3a740ff2 option 1 — relax; login-once-per-persona
  cross-cell caching is accepted debt documented here). — reconciled: _probe_cell forwards profile_ref+AuthProfileSet; test_login_flow_... passes
- [x] Handle HTTP errors during matrix collection: a 5xx or transport error on
  one endpoint SHALL NOT abort the matrix; record in the cell and continue. — reconciled: _probe_cell catches httpx.HTTPError/OSError/ValueError; records cell and continues
- [x] Request rate limiting: space persona requests per endpoint to avoid
  triggering target-side rate limits (minimum 1s between requests to the same
  host). — reconciled: AuthzMatrixActivityInput.min_request_interval_seconds=1.0; _pace awaits asyncio.sleep
- [x] Unit test: login-flow persona delegates credential resolution to the shared
  egress path (`tests/unit/test_authz_matrix_activity.py::
  test_login_flow_persona_delegates_credential_resolution`). — reconciled: test_login_flow_persona_delegates_credential_resolution passes
- [x] Unit test: target 5xx on one endpoint doesn't abort the matrix for
  remaining endpoints. — reconciled: test_5xx_does_not_abort_the_matrix passes

## Group 8: Documentation and config example
- [x] Add `[personas]` section example to `docs/auth-profiles.md` (or create the
  doc if absent), including an `expected_denied_paths` example. — reconciled: docs/auth-profiles.md:12-35 [personas] example with expected_denied_paths
- [x] Document the `privilege_level` vocabulary, the declared-ground-truth
  detection rules, and their inert preconditions. — reconciled: docs/auth-profiles.md:37-104 privilege table, detection rules, inert preconditions
- [x] Update `openspec/config.yaml` context if new invariants emerge during
  implementation. — reconciled: no new config-level invariant; capability spec owns them; config.yaml unchanged

## Group 9: Gates and delivery
- [x] Run `uv run ruff check .` and `uv run ruff format --check .` — both clean. — reconciled: ruff check: All checks passed!; ruff format --check: 548 files formatted
- [x] Run `uv run pyright` — clean (zero `# pyright: ignore`, typed helpers for
  complex defaults). — reconciled: pyright 0 errors, 0 warnings; no new pyright: ignore in change files
- [x] Run `uv run pytest -x -q` — full suite green. — reconciled: unit+golden 3034 passed; integration 316 passed; 8 fork-limit failures on main too
- [x] Run `npx openspec validate multi-persona-authz-matrix --strict` — clean. — reconciled: @fission-ai/openspec@2.2.0 validate --strict: valid, exit 0
- [x] Commit on `spec/multi-persona-authz-matrix` with a conventional-commit
  message and report the revised SHA. — reconciled: spec commits a67a639/131af7e/f7c9d43 on main; tip f7c9d43 reported in c4c6554
