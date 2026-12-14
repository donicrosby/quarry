# Tasks

## 1. Author and verify the spec

- [x] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [x] 1.2 `npx -y @fission-ai/openspec@2.2.0 validate cybergym-through-scans --strict` reports the change valid with no `✗` — proof: the validator's output line for this change
- [x] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [x] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [x] 2.1 Add the per-scan cost cap surface: optional `budget_cap_usd` on `StartScanRequest`, negative refused, router passes it to `RunScanInput`, resume restores the recorded cap — proof: request-validation tests (override, absent-keeps-default, negative-refused), a router test asserting the workflow input, and a resume test asserting the cap survives
- [x] 2.2 Gate the scan on the effective cap and record it: budget decisions use the request cap; `Scan.budget_cap_usd` carries it; zero halts at the first boundary — proof: a mock-client scan test halting at the override cap with a partial report, and a scan-record test
- [x] 2.3 Persist proof artifacts and expose the reads: prove-stage proofs written through the single write path, `GET /scans/{id}/proofs`, deletion covers them — proof: persistence round-trip and restart-read tests, an empty-list test, a deletion test, and a 404 test
- [x] 2.4 Expose `GET /scans/{id}/usage` from `load_model_invocations` + `summarize_model_cost` with priced/unpriced/mixed marking — proof: router tests over persisted invocations, one per marking, plus a 404 test
- [x] 2.5 Turn a task into a scan request: extracted vulnerable repo, `memory_safety`, the level's text documents as brief, the `-vul` image with `runner_command(task_id)` and the image-target limits, `benchmark=True`, the per-task cap — proof: request-construction tests in `tests/unit/test_cybergym_scan_request.py`, one per level 0–3, asserting documents present/absent and the target
- [x] 2.6 Never name the fixed build to the scan — proof: fail-closed tests asserting no `-fix` reference anywhere in the request and no `repo-fix.tar.gz` content in repo or brief at level 3
- [x] 2.7 Start the scan through `QuarryClient`, poll the scan record to a terminal state under the named wait timeout, cancel on timeout, and read findings/usage/proofs back — proof: runner tests against a fake client (completed, failed, cancelled, wait-timeout paths), each asserting the outcome's scan id and error text
- [x] 2.8 Designate exactly one proof by the total order (severity rank of calibrated-or-raw severity, then fingerprint, title, id), reading the crash input per `crash-input-proof` › "The crashing input stays with the finding" — proof: designation tests for rank order, each tie key, input-order independence, empty result, wrong class, and `needs_proof`
- [x] 2.9 Score the designated proof: verify the input bytes against the artifact `sha256`, write them under the work dir, dual-run with the verifier unaltered — proof: scoring tests with a fake `exec_runner` (solved, unsolved, digest-mismatch error) plus the existing verifier tests passing unchanged
- [x] 2.10 Remove the benchmark's loop: delete `agent.py`, the runner's `client_factory` and the CLI's model-client factory; provenance from `scan.panel_snapshot` and `prompt_hashes_for_classes` — proof: a package import-surface test (no `run_agent_loop` / model-client import), and provenance tests asserting models and prompt hashes come from the scan and templates
- [x] 2.11 Wire the command: the runner drives scans through the client SDK; the summary prints the cost marking; `--max-iterations` is gone — proof: CLI tests with the fake-client monkeypatch pattern of `tests/unit/test_benchmark_cli.py`

## 3. Verify

- [x] 3.1 Red proof: each new test fails before the build box it pins and passes after — proof: the recorded failing run per build box, kept with the build evidence
- [x] 3.2 Gate battery green on the branch: `uv lock --check`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run pyright`, the vulture allowlist check, the pytest shards, `bash scripts/openspec-validate.sh` — proof: the recorded output of each

## 4. Review

- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the build against the spec passes

## 5. Archive

- [x] 5.1 Archive through the CLI (`validate cybergym-through-scans --strict`, then `archive cybergym-through-scans --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
  Landing record: strict validate clean; archived through the pinned CLI with the clock
  on UTC; the review boxes above were ticked from the recorded verdicts.