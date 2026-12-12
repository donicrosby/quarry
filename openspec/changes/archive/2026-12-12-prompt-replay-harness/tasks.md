# Tasks: prompt-replay-harness

## 1. Input resolvers (foundation)

- [x] 1.1 Write failing tests for a `quarry_replay` resolver that loads a candidate finding + panel JSON + repo path for `replay validate` from a prior scan's DB (mirror `scripts/replay_validate.py`'s `_load_candidate` / `_resolve_validate_panel_json`); verify fail (Red) — reconciled: test_replay_resolvers.py TestValidateResolver resolves candidate+panel+repo; 32 replay tests pass
- [x] 1.2 Implement `src/quarry_replay/resolvers.py` with the validate resolver; verify 1.1 passes (Green) — reconciled: resolvers.py resolve_validate_inputs loads candidates; panel via load_quarry_config+resolve_panel
- [x] 1.3 Write failing tests for fail-loud behavior: resolver raises a named error when the scan predates a required input (no KB key, no candidates for class); verify fail — reconciled: fail-loud tests pass: unknown scan, no class candidates, missing arch doc/ledger/finding/sub_index
- [x] 1.4 Implement fail-loud resolution (explicit errors, no fabricated fallbacks); verify 1.3 passes — reconciled: resolvers.py raises ReplayResolutionError at each missing input; no fabricated fallback path
- [x] 1.5 Write failing tests for hunt/gapfill/prove/trace/recon resolvers reconstructing each activity's call args from persisted state (agent tasks, KB artifacts, findings, target endpoint); verify fail — reconciled: TestHunt/Gapfill/Prove/Trace/Recon resolvers reconstruct each activity's args; all 32 replay tests pass
- [x] 1.6 Implement the remaining resolvers; verify 1.5 passes — reconciled: resolve_hunt/gapfill/prove/trace/recon_inputs implemented in resolvers.py; replay tests pass

## 2. Replay runner + provenance tagging

- [x] 2.1 Write failing tests for a `quarry_replay.runner` that invokes a given activity function directly with resolved args under a resolved panel, and records invocations with a replay marker (not a scan marker); verify fail — reconciled: test_invokes_activity_and_prints_result + test_mock_replay_records_replay_tagged_invocations pass
- [x] 2.2 Implement the runner (direct activity call, model routing via `load_quarry_config`+`resolve_panel`, replay-tagged invocation recording); verify 2.1 passes — reconciled: runner.py run_replay direct-calls activities; tag_invocations_as_replay stamps workspace_id=replay
- [x] 2.3 Write failing tests that replay does NOT mutate scan state: scan status/findings/events unchanged after a replay; verify fail — reconciled: test_replay_runner.py TestReplayReadOnly: validate+hunt replays leave scan/candidates/events unchanged
- [x] 2.4 Implement read-only enforcement (no scan-record writes in the replay path); verify 2.3 passes — reconciled: runner._invoke never forwards db_path; each activity call passes replay_mode=True
- [x] 2.5 Write failing tests for `--mock` mode: mock panel selected explicitly, no network call, output header labels result as mock; verify fail — reconciled: test_mock_makes_no_network_call (factory uncalled) + test_header_lines_label_mock_mode pass
- [x] 2.6 Implement `--mock` selection + output labeling; verify 2.5 passes — reconciled: resolvers._mock_panel + PanelSelection.header_lines emit replay=1 mode=mock header lines

## 3. CLI

- [ ] 3.1 Write failing tests for `quarry replay validate|hunt|gapfill|prove|trace|recon` CLI wiring (arg parsing → resolver → runner → printed result); verify fail — NOT DONE: no quarry replay command group and no CLI test anywhere in src/quarry_cli/ or tests/
- [ ] 3.2 Implement the `replay` command group in `src/quarry_cli/`; verify 3.1 passes — NOT DONE: src/quarry_cli/main.py registers no replay typer app; only scan rerun --mode replay exists
- [ ] 3.3 Retire or shim `scripts/replay_validate.py` to call the new `replay validate` path (keep behavior identical); update its docstring — NOT DONE: scripts/replay_validate.py still calls validate_activity directly; no new replay path to shim
- [ ] 3.4 Verify `replay validate` reproduces `scripts/replay_validate.py`'s output shape against a real prior scan DB (manual check, no new spend beyond one cheap replay) — NOT DONE: requires the replay validate CLI (3.2); no record of a manual check against a real scan DB

## 4. Mock-panel golden tests + gate

- [x] 4.1 Write a mock-panel golden replay test per stage: input resolves, activity runs, result structurally valid, no network/Temporal; run all — reconciled: test_replay_runner.py TestReplayRunnerAllStages asserts result shape for all six stages under mock
- [x] 4.2 Run the full unit suite (`uv run pytest tests/unit -q -n 2`) and confirm no regressions — reconciled: uv run pytest tests/unit -q -n 2: 2975 passed, 8 skipped in 16:29
- [x] 4.3 Run lint + typecheck (`uv run ruff check . && uv run pyright`) clean — reconciled: uv run ruff check . clean; ruff format --check clean; pyright 0 errors, 0 warnings

## 5. Docs

- [ ] 5.1 Add a "Prompt iteration with replay" section to the README or docs describing `quarry replay <stage>` usage, mock vs real modes, and the read-only/replay-tagged guarantees — NOT DONE: README/docs have no "Prompt iteration with replay" section; quarry replay usage undocumented
- [x] 5.2 `openspec validate prompt-replay-harness --strict` clean; tick all boxes in the landing commit — reconciled: npx @fission-ai/openspec@2.2.0 validate prompt-replay-harness --strict: valid; done boxes ticked here
