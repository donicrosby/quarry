# AGENTS.md — Quarry

## Commands

```bash
# Full verification loop (run in this order)
uv run ruff check .          # lint
uv run ruff format --check . # format check
uv run pyright               # strict type checking
uv run pytest -x -q          # full test suite

# Single test file
uv run pytest tests/unit/test_client.py -v
uv run pytest tests/integration/test_e2e_temporal.py -v

# Setup
uv sync --extra dev
uv run pre-commit install && uv run pre-commit install --hook-type commit-msg
```

## Architecture

Quarry is a local-first vulnerability research harness. All packages live under `src/` (no `src/quarry/` flat layout — each subpackage is its own installable module):

| Package | Purpose |
|---|---|
| `quarry` | Core schemas, config, fingerprints (`compute_fingerprint`, sink-locator dedup key), panel/focus resolver (`panel_config.py`), operator briefs (`operator_brief.py`), image-target references (`image_target.py`) |
| `quarry_activities` | Temporal activities (side effects: git, filesystem, DB, regex scanning, recon; image targets and crash-input runs: `ensure-target-image`, `check-staging-visibility`, `target-input-run`, `crash-input-turn`) |
| `quarry_workflows` | Temporal workflows (pure orchestration — **no I/O**) |
| `quarry_worker` | Standalone Temporal worker entrypoint |
| `quarry_server` | FastAPI HTTP API + in-process Temporal worker (via lifespan) |
| `quarry_client` | httpx client SDK for CLI/TUI to talk to server |
| `quarry_cli` | Typer CLI (`quarry scan run/diff/resume/rerun/cancel/list/status`, `quarry benchmark local`, `quarry benchmark cybergym`) |
| `quarry_tui` | Textual TUI consuming the HTTP API; includes `ScanLaunchScreen` with focus selection and `LiveAgentScreen` (the agent feed: reasoning dim, action hypothesis, status glyphs, bounded transcript; a running scan opens into it, a finished one into findings) |
| `quarry_persistence` | SQLite via SQLAlchemy (server + activities only) |
| `quarry_plugins` | Vulnerability scanners (secrets, IDOR, command-injection) + context-injector plugins (`context/kb_context.py` resolves KB references into prompt context) |
| `quarry_benchmark` | External benchmark harness (CyberGym): manifest/subset, HF materialization, task → ordinary-scan request, scan reads (findings/usage/proofs), one designated proof scored by the docker dual-run verifier (upstream exit-code semantics: crash on `-vul`, 0 on `-fix`, 137→300 timeout), checkpointed runner → `BenchmarkRunResult` artifacts with full provenance; CLI `quarry benchmark cybergym --manifest … --work-dir … --run-id … [--verify-only --reference-poc-dir … | --agent] [--rerun]` |
| `quarry_models` | Model layer: redaction scrubber, safe prompt construction, `run_agent_loop`, guards, `ModelClient` (Mock + LiteLLM), `checklist.py` (adversarial checklist verdict) |
| `quarry_tools` | Guarded tool registry — `ToolSpec`, `ToolRunner`, `BUILTIN_REGISTRY` (static: `read_file`, `list_dir`, `grep`, `search_code`, the binary-inspection tools; dynamic/dispatch-only: `http_request`, `run_in_sandbox`, `browser_session`) |
| `quarry_artifacts` | Artifact storage — `LocalArtifactStore` (filesystem-backed) |
| `quarry_integrations` | Finding sinks — dry-run Jira/Slack delivery, idempotent per scan |

**Data flow**: CLI/TUI → `QuarryClient` (httpx) → FastAPI server → Temporal workflow → activities → SQLite/filesystem. A `kb-recon` activity (cpc slice 2) builds a knowledge-base root index per scan; the `kb_context` injector (cpc slice 3) resolves KB references into rendered hunt/gapfill/validate prompt context, with inline fallback when references are absent. A scan may name a prebuilt image as its live target. `ensure-target-image` inspects it (pulling only when it is missing) and records the digest of the exact bytes, before anything timed runs; in PROVE the crash-input loop proposes an input (`crash-input-turn`), runs it against that digest with `--pull never` (`target-input-run`), and feeds the run's output back inside the untrusted region.

**Dedup keys on the sink (cpc slice 7)**: `dedup_impl` groups findings by `compute_sink_dedup_key` — the sink locator (`evidence_path[0]`, the ordered sink-first path) + title — falling back to the legacy `root_cause_key` only for findings without an ordered path. Every finding-construction site (hunt parse, secrets plugin, diff scan, FinalFinding promotion) populates `evidence_path`; reads that used to take `source_refs[0]` (dynamic-evidence link, benchmark file key) prefer `evidence_path[0]` now. `source_refs` is retained for back-compat and fallback only — no stage relies on its ordering.

**Attribution (cpc slice 7)**: prompt content adapted from the Mantis security-review skills (Apache-2.0, via Keygraph Shannon 3.0) carries an in-file header, is named in `THIRD_PARTY_NOTICES.md`, and `openspec/config.yaml` requires preserving that attribution in derived prompt content.

## Critical Constraints

### Agent harness

- **`run_agent_loop` runs inside activities only.** Never call it in workflow code — workflows are pure orchestration. All multi-turn model interaction happens inside `quarry_activities/recon_*.py` (and future hunt/prove activities).
- **Instruction/evidence separation.** All target-controlled content enters the loop via `<target_content>` tags (after `scrub()`, and after `neutralize_target_content_tags` makes the tag's own spellings inert in it). Scope exclusions live in the instruction envelope (system message), never inside `<target_content>`.
- **Memory-safety needs a crash.** A `memory_safety` candidate is never proven by reading alone: `validate_impl` keeps it `needs_proof` without a demonstrated crash (`_has_demonstrated_crash`), and dynamic HTTP evidence never promotes it (`promote_with_dynamic_evidence` returns `None` for the class). An operator brief (the scan's `BriefDocument` list) is rendered into hunt, gapfill and prove prompts only, never the validator's; each document is size-bounded (name and text) and its tag spellings are neutralized before rendering. A started scan runs the prove loop by default when it names an image target — the request's `proof_enabled` flag overrides both ways, and an unset flag derives from the image target — and keeps a memory-safety finding needs-proof without one.
- **Iteration and budget caps.** `max_iterations` and `BudgetSpec.max_cost_usd` are hard limits; `run_agent_loop` returns `stop_reason="max_iterations"` or `"budget_exceeded"` when either fires.
- **Repo-root path restriction.** `ToolRunner` resolves all `path` inputs via `Path.resolve()` + `is_relative_to()` and raises `ToolSecurityError` on escape. No tool may read files outside the repo root.
- **Role allowlist.** Each `ToolSpec` declares the roles allowed to call it. `ToolRunner.run()` raises `UnauthorizedToolError` if the current role is not in that list.
- **Guard taxonomy.** After every model turn `check_leaked_secret`, `check_schema_mismatch`, and `check_unauthorized_action` are checked; a hit returns `stop_reason="guard_triggered"`.

### Temporal rules
- **Activities are SYNC** (`def`, not `async def`). Worker uses `ThreadPoolExecutor`.
- **Workflow code is pure orchestration**: no `Path`, `open()`, `os.`, `subprocess`, `httpx`, SQLAlchemy, `datetime.now()`, `uuid.uuid4()`. All side effects live in activities.
- **Activity inputs**: Pydantic `BaseModel` with `ConfigDict(frozen=True)`, never dataclasses or tuples.
- **`pydantic_data_converter`** from `temporalio.contrib.pydantic` is configured on both worker and test fixtures.
- **Activity wrapper pattern**: `@activity.defn` wrapper takes BaseModel input, calls original function. Original kept for direct-call backward compat.
- **`activity.heartbeat()`** wrapped in `suppress(RuntimeError)` for direct-call compat.
- Task queue: `quarry-control`.
- All DB writes from workflows go through `persist-scan-state` activity.
- Workflow ids name the run (`quarry-scan-{scan id}`, `quarry-test-{label}-{scan id}`, base id + `-resume-{uuid}`); a scan records its current workflow id in `metadata`, and the status/cancel endpoints resolve through it, falling back to the scan id for scans recorded without one.
- **Use the default sandboxed workflow runner everywhere** (server and tests). The `temporal_worker` test fixture is sandboxed on purpose so determinism violations (e.g. `datetime.now()` from a helper called inside a workflow) fail in tests, not just in production. Pass `workflow.now()` / `workflow.uuid4()` into model constructors rather than relying on wall-clock defaults.

### Type safety
- **Zero `# pyright: ignore`** policy. Zero `# type: ignore` (except justified test-only with documented reason).
- `Field(default_factory=list)` with complex types (e.g., `list[SourceRef]`) causes pyright `reportUnknownVariableType`. Use typed helper functions like `_empty_source_refs()` instead.
- `reportUnknownMemberType = "none"` in pyright config — don't re-enable.

### Code style
- **Conventional commits** enforced by pre-commit hook (`feat:`, `fix:`, `refactor:`, `test:`, etc.).
- Git commands must use `GIT_MASTER=1` prefix to bypass interactive prompts.
- `from __future__ import annotations` at top of schema/model files.
- All `str` fields at Temporal boundary — no `Path` objects in activity inputs/outputs.

### No time references
- Never include week numbers, day numbers, or date references in code or commit messages.

### Model layer (`quarry_models`)
- **All target-controlled content is untrusted.** It only enters a prompt through `redaction.scrub` (the single chokepoint) and must be wrapped in `<target_content>` tags via `prompting.build_prompt` — never as instructions.
- **Model access goes through the sync `ModelClient` protocol** (`complete_structured`); `litellm_client.py` is the only place LiteLLM/provider SDKs are imported. `MockModelClient` backs all tests — no API keys, no network.
- **Model output is never trusted**: `validation.parse_and_validate_output` parses into a typed schema and rejects unauthorized actions per role (deny-by-default) and any leaked secrets.
- `temperature=0.0` default; prompt retention defaults to `metadata_only`.

## Testing

- **pytest-asyncio** in `auto` mode — async tests just work, no decorators needed.
- **Warnings are errors:** `filterwarnings = ["error"]` fails every test run on any warning, locally and in CI; CI steps that run project code outside pytest set `PYTHONWARNINGS=error`.
- **Temporal integration tests** use `temporal_env`, `temporal_client`, `temporal_worker` fixtures from `tests/conftest.py`. These start a `WorkflowEnvironment` with the test server and register all activities + all three workflows (`RunScanWorkflow`, `RunDiffScanWorkflow`, `ReconWorkflow`). Activities are registered automatically via `quarry_activities.registry.discover_activities()` — the same registry the server and standalone workers use; never hand-list activities anywhere (the old three-place list is banned; enforced by `tests/unit/test_worker_registration_parity.py`).
- **No source-grep registration tests.** Never add a test that greps `app.py`/`main.py`/`conftest.py` source for an activity name (e.g. `assert "x_activity" in source`) — that encoding of the hand-list era broke on every registry refactor and is banned; `tests/unit/test_worker_registration_parity.py` (all workers register exactly `discover_activities()`) and `tests/unit/test_activity_registry.py` (every scheduled name registrable) are the only registration guards.
- Integration tests create real git repos via `subprocess.run(["git", ...])` in `tmp_path`.
- ~1850 tests across unit/integration/golden; some are skipped (missing-binary guards for `rg`/`ast-grep`). Do not hard-code test counts here — check `pytest --collect-only -q`.

## Environment

- Python 3.12+, managed by `uv`.
- Settings via `QUARRY_` env vars (see `src/quarry/config.py`). Optional `quarry.toml` config (copy `quarry.toml.example`); no credentials in the TOML.
- Temporal server: `docker compose -f docker-compose.temporal.yml up` (port 7233, UI 8233).
- FastAPI server: `uv run quarry server` (port 8000, starts Temporal worker in-process).
- `--no-worker` flag on server disables in-process worker for manual worker deployment.

## Worktree workflow (per-task checkouts)

- **Every automation task works in its own git worktree** on a task branch cut from the current `main` when the task starts and removed when the task completes (kept if it holds uncommitted or unpushed work). The task carries its worktree's absolute path — use that path. A workspace path handed down through an environment variable can be empty in a nested shell, and `cd ""` lands in the shared checkout.
- **Never edit the shared checkout at the repository root or another task's worktree.** Read other branches by ref from your own worktree (`git diff main...<branch>`); never enter their directories to "fix" something.
- **Commit on the task branch; do not push unless the task says so.** Landing goes through a pull request. Commit subjects and pull-request text name the work by what it does — no task identifiers, nothing from "No time references".
- **Raw evidence dies with the worktree.** Logs, scan databases and benchmark output under ignored paths are deleted with it; copy whatever a record cites to the task's evidence directory before completing.
- `quarry.toml` is machine-local and gitignored — never commit it.

## Spec store (OpenSpec)

Every change lands through the in-repo store under `openspec/`, and the CLI is pinned:
`npx -y @fission-ai/openspec@2.3.0`. The gate is `bash scripts/openspec-validate.sh`
(it must print `openspec: OK`; CI runs it on every push, and the pre-commit hook runs
it on commits that touch `openspec/`).

- **Tick as you land.** The commit that lands a task ticks its box in that change's
  `tasks.md`.
- **A review of code requires that the boxes are ticked for work that is actually
  done.** Reviewers check `tasks.md` against the diff both ways — done work left
  unticked, or a ticked box whose work is not in the tree — and a mismatch is a required
  change, never a nit.
- **Close through the CLI.** `validate <id> --strict`, then `archive <id> --yes`.
  `openspec/specs/` is CLI-written only: never hand-edit it, never hand-move a change
  directory. A delta that creates a new capability starts with
  `# <capability> Specification` and a `## Purpose` section, or the archive writes a
  placeholder that fails `--strict`.
- **Read a validate run by its `✗` lines and `Totals:` line.** A `⚠` detail line can
  print after a different item's status line.

## Key Schemas

- `src/quarry/schemas.py` — `Scan`, `CandidateFinding`, `FinalFinding`, `EvidencePathElement`, `DeploymentIntent`, `ReVerificationOutcome`, `VerdictDefaults`, `GitDiff`, `ChangedFile`, `ImpactedCodeRegion`, `DiffLabel`, `ScanStatus`, `ArchitectureDoc`, `Subsystem`, `TrustBoundary`, `BuildCommand`, `AgentStep`, `AgentLoopResult`, `ScopeExclusion`, `SubsystemAssignment`, `ChecklistConstraint`/`ChecklistOutcome`/`ChecklistItem` (adversarial checklist verdict), `KBRootIndex`/`KBComponentEntity`/`KBVulnClassNote`/`KBDependencyGraph`/`KBContextProvenance` (knowledge base), `ProductionFileStatus`/`ProductionFileAccounting` (coverage file accounting), `BriefDocument`, `ImageTargetSpec`/`ResolvedImageTargetSpec`, `TargetInputCapture`/`TargetInputRunRecord` (image targets and crash-input runs; `VulnerabilityClass.MEMORY_SAFETY`, `ArtifactKind.TARGET_INPUT`), etc.
- `src/quarry/panel_config.py` — `QuarryConfig`, `load_quarry_config`, `resolve_panel`, `resolve_focus`.
- `src/quarry_activities/inputs.py` — All Pydantic BaseModel activity input classes.
- `src/quarry_server/schemas.py` — FastAPI request/response models.

## Workflows

- `RunScanWorkflow` — full repo scan (SNAPSHOT → RECON → HUNT → VALIDATION → AGENTIC_VALIDATE → GAPFILL → DEDUP → PROVE → TRACER → COVERAGE → REPORT → INTEGRATING; with a CALIBRATE step post-validation that re-scores each validated finding's severity). Supports resume and cancellation. The COVERAGE stage runs the `build-coverage-ledger` activity (production-file accounting: covered / intentionally-excluded / gap per manifest entry), persists a coverage-ledger artifact, and feeds the report's `## Coverage` section (scanned vs skipped, honest gaps). GAPFILL appends exploratory investigations when `scan_defaults.exploratory_injection_fraction` > 0 (default 0.3, cap 0.5) — class-neutral hunt tasks over ledger gap paths. INTEGRATING fires dry-run sinks after the report is written.
- `RunDiffScanWorkflow` — commit-to-commit diff scan (GIT_DIFF → MAP_REGIONS → SCAN_REGIONS → VALIDATE → REPORT). Only scans changed regions.
- `ReconWorkflow` — language-agnostic structural recon (orchestrator → parallel subsystem activities → synthesis → `ArchitectureDoc`). Task queue: `quarry-control`. The orchestrator reads repo layout and manifests with no model call; subsystem activities run `run_agent_loop(role="recon")`; synthesis merges into an `ArchitectureDoc` (primary language, subsystems, entry points, trust boundaries).

## Server Endpoints

- `POST /scans` — start full scan
- `POST /scans/diff` — start diff scan
- `GET /scans` — list scans
- `GET /scans/{id}` — get scan
- `GET /scans/{id}/findings` — get findings
- `GET /scans/{id}/agents` — list the scan's agent instances (role, instance, turn counts)
- `GET /scans/{id}/agents/{role}/{instance}/events` — the agent feed: rows by `after_seq`/`limit` as JSON, or an SSE stream when `Accept: text/event-stream`
- `GET /scans/{id}/proofs` — get the scan's persisted proof artifacts
- `GET /scans/{id}/usage` — get the scan's model usage summary (priced/unpriced/mixed)
- `GET /scans/{id}/status` — SSE stream
- `GET /scans/{id}/events` — event stream (SSE variant)
- `POST /scans/{id}/cancel` — cancel scan (409 if already ended)
- `POST /scans/{id}/resume` — resume from checkpoint
- `POST /scans/{id}/replay` — re-render report from stored findings (no new model calls)
- `GET /scans/{id}/integrations` — list integration deliveries for a scan
- `GET /healthz` — health check
