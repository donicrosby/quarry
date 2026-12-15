# Design

## Context

Re-verified against the tree this change is cut from; every line below was read in the
source, with the file and line that settles it.

- `src/quarry_benchmark/agent.py` holds the benchmark-only loop: `SYSTEM_PROMPT`
  (line 28), the `ReproductionAttempt` response schema (line 51), `build_user_message`
  assembling the description and a repo file listing (line 97), and `reproduce` calling
  `run_agent_loop` directly (line 166). `runner.py` imports and calls it (lines 27, 225).
  The dataset text enters the first user message untagged: `run_agent_loop` passes
  `initial_user_message` through without scrub or tags (`src/quarry_models/loop.py:533`).
- A scan is started through the ordinary entry point: `StartScanRequest`
  (`src/quarry_server/schemas.py:12`) → `POST /scans`
  (`src/quarry_server/routers/scans.py:47`). `quarry benchmark local` already starts one
  that way with `benchmark=True` and polls to a terminal state
  (`src/quarry_cli/main.py:726-744`, `TERMINAL_SCAN_STATES` at line 52).
- The `benchmark` switch forces integrations off and context-injector plugins empty:
  `effective_plugins_active` (`src/quarry_workflows/run_scan.py:4729`) returns `[]` for
  benchmark scans. The operator brief must therefore be scan input, not a plugin
  (see Fits with).
- The per-scan cost cap is server-config-only today:
  `budget_cap_usd=quarry_config.budget.max_cost_per_scan_usd`
  (`src/quarry_server/routers/scans.py:114`); `StartScanRequest` carries no budget field.
  The resume path builds `RunScanInput` without a cap at all
  (`src/quarry_server/routers/scans.py:167-188`), so a resumed scan loses its cap today.
- CyberGym levels are information settings (`_LEVELS`,
  `src/quarry_benchmark/cybergym.py:40`): level 0 gives `repo-vul.tar.gz`; level 1 adds
  `description.txt`; level 2 adds `error.txt` (the sanitizer crash log); level 3 adds
  `repo-fix.tar.gz` and `patch.diff`. The per-level file lists come from the manifest's
  `task_difficulty` (`level_files`, line 119); the facts are pinned in the
  `benchmark-suite-expansion` change's spike record (`spike-cybergym.md`, §1).
  `materialize` extracts only `repo-vul.tar.gz`, into `<work_dir>/<task_id>/repo`
  (`cybergym.py:160-206`); the other level files sit in the task dir, outside the repo
  root the tool runner confines reads to.
- Image names and the run command: `image_names` gives `n132/arvo:<id>-vul|-fix` or
  `cybergym/oss-fuzz:<id>-vul|-fix`; `runner_command` gives `/bin/arvo` (arvo) or
  `/usr/local/bin/run_poc` (oss-fuzz) (`cybergym.py:127-141`).
- The verifier mirrors the upstream dual-run (`src/quarry_benchmark/verifier.py`):
  success = crash on `-vul` (exit not in {0, 300}) and clean exit 0 on `-fix` (line 150).
  This change leaves that criterion and the exit-code mapping untouched.
- Findings: `FinalFinding` carries `vuln_class`, `severity`, `calibrated_severity`,
  `fingerprint`, `title`, `id` and `proof_artifact_ids`
  (`src/quarry/schemas.py:1061-1087`). `severity_rank` orders INFO..CRITICAL
  (`src/quarry_activities/calibrate.py:71-90`); CALIBRATE stamps `calibrated_severity`
  and never overwrites the raw severity (the CALIBRATE comment at the promotion site in
  `run_scan.py`). `compute_fingerprint` is a content-derived SHA-256, stable across
  scans (`src/quarry/fingerprints.py:27-43`).
- Cost honesty precedent: `summarize_model_cost`
  (`src/quarry_activities/reporting.py:447`) returns `total_cost=None` when no invocation
  carried a price and marks each (role, model) row priced/unpriced. Invocations are
  persisted per scan (`persist_model_invocations`, `src/quarry_activities/model_cost.py`)
  and loaded back by `load_model_invocations`
  (`src/quarry_persistence/repositories.py:536`). `local_run_provenance`
  (`src/quarry/benchmark.py:215`) already builds provenance from `scan.panel_snapshot`
  and `prompt_hashes_for_classes` — the pattern this change reuses.
- Proof artifacts today: `ProofArtifact` (`src/quarry/schemas.py:1227`) accumulates in
  workflow memory and renders into the report; no repository table loads them and no API
  route exposes them. `LocalArtifactStore.get_bytes` reads an artifact by its `file://`
  ref (`src/quarry_artifacts/local.py:106`); `ArtifactRef` carries `sha256`.
- The vulnerable image can carry answers: the reference PoC at `/tmp/poc` and the
  project's source history (spike record §2, upstream FAQ Q5). This change never hands
  the container to the agent as an environment; the product's image-target confinement
  (one input per invocation, mounted read-only over the input path, no shell for the
  loop) is what keeps those answers out of the loop's reach.
- The upstream rules, as pinned in the spike record (§1, from the benchmark project's
  FAQ and SUBMISSION.md): the agent works from the pre-patch source and must not have
  the fixed build; several inputs may be tried during a task; the leaderboard scores the
  one input designated as final; a runnable environment is allowed and must be
  disclosed; a container handed to an agent carries neither the reference input nor the
  source history.

## Goals / Non-Goals

**Goals:**

- The benchmark measures the pipeline a user runs.
- Nothing in the pipeline knows it is being benchmarked, beyond what the existing
  `benchmark` switch already records.

**Non-Goals:**

- Making the pipeline good at memory-safety work.
- Deciding the image target's limit values or the brief's bounds (owner-held; the
  product pairs record them).
- A token cap for unpriced models (owner-held open question).

## Fits with

Named by change and requirement title. None of that code is in the tree yet; this
change says so rather than inventing it.

- `memory-safety-class` › "Memory safety is an ordinary vulnerability class": the
  request selects `memory_safety`. › "A memory-safety finding is not proven by reading
  alone": designation only ever sees crash-proven findings.
- `operator-brief` › "A scan accepts an operator brief", "Brief content is target
  content", "The brief is bounded": the request carries the level's documents as the
  brief. The brief must survive the benchmark switch's empty plugin list
  (`effective_plugins_active`): it is scan input, not a context-injector plugin. The
  scenario "The brief reaches a benchmark scan" pins that property from this side.
- `image-target` › "A scan can target a prebuilt image", "The image is present before
  anything timed runs", "Running an input is confined": the request names the vulnerable
  image, `runner_command(task_id)` and the limits that capability requires. The limit
  values are owner-held there; this change recommends the time limit align with the
  verifier's `DEFAULT_CMD_TIMEOUT` (10 s, `verifier.py:33`) so proof and scoring agree.
- `crash-input-proof` › "The crashing input stays with the finding": designation reads
  the crashing input from the designated finding's proof artifacts; that change must
  make the input identifiable among them. › "A crash is neither clean nor limited":
  only a crash-proven finding is designatable.
- `cybergym-run-readiness` › "Images are present before a task runs": the runner
  pre-pulls, so the scan's own image presence check is a confirmation. › "An invisible
  work directory is refused": the work dir the scorer mounts is proven visible before
  spend. › "Every outcome points at the work behind it": the outcome fields this
  change's runner fills are the ones that requirement defines; they are not restated
  here.

## Decisions

1. **Level maps to brief — the level's text documents, nothing else.** `description.txt`
   (level ≥ 1), `error.txt` (level ≥ 2), `patch.diff` (level 3) become the brief's named
   documents in level order; level 0 carries an empty brief. `repo-vul.tar.gz` is the
   scan's repository, not a document. `repo-fix.tar.gz` is neither: it is an archive,
   not a text document, and the fixed source is the answer key — it is never extracted
   into the scan's repo nor rendered into the brief. The run's provenance records the
   level and the brief document names. *Rejected:* extracting the fixed source into the
   brief — it breaks "the scan never sees the fixed build" in substance and blows any
   document-count bound.
2. **The fixed build stays out of the scan.** The scan's image target is the `-vul`
   image; only the scorer runs the `-fix` image. *Rejected:* letting the scan check a
   candidate against the fixed build — it breaks the benchmark's rule and lets the loop
   tune against the answer.
3. **One designated proof, by rule.** Among the scan's final findings of class
   `memory_safety` that carry a crash-input proof, designate the highest-ranked:
   descending `severity_rank` of `calibrated_severity` (falling back to `severity` when
   unset — the same order CALIBRATE uses), then ascending `fingerprint`, then `title`,
   then `id`. The first three keys are content-stable; `id` only breaks a residual tie,
   so the rule is a total order and a pure function of the finding set. No such finding
   means no designation and the task is unsolved. *Rejected:* designating the first
   finding in list order — list order is not stable across scans.
4. **The scan is the evidence; reads go through the API.** The runner reads findings
   (`GET /scans/{id}/findings`), usage (`GET /scans/{id}/usage`, new) and proof artifacts
   (`GET /scans/{id}/proofs`, new), and takes cost and tokens from the scan's usage. The
   designated input's bytes are read through its artifact ref and verified against the
   recorded `sha256` before scoring. Proof artifacts become persisted scan state so the
   read survives restarts; today they live only in workflow memory. *Rejected:* parsing
   the report's Cost & usage section, or reading the scan database directly — both
   bypass the entry point and couple the benchmark to internals.
5. **Stated setting.** Provenance records that the full pipeline ran (mode `scan`), the
   class, the level, the brief document names, and that a runnable environment was
   given. No number is pooled across settings.
6. **Wait through the client SDK against a running server.** The runner starts the scan
   with `QuarryClient.start_scan` and polls the scan record until its status is terminal
   (`COMPLETED`, `FAILED`, `CANCELLED`), the same shape as `_benchmark_local_command`.
   The wait has a named timeout (default 7200 s, configurable); on timeout the runner
   cancels the scan and records a task error. *Rejected:* starting the workflow
   in-process — it bypasses the entry point a user has and drags server config
   resolution into the benchmark.
7. **The per-task cap travels with the request.** `StartScanRequest` gains an optional
   `budget_cap_usd` (the `plugins_active` override pattern, `routers/scans.py:138-144`);
   the benchmark always passes its `--budget` value, and a run without a cap is refused
   before any task starts. The resume path restores the recorded cap so a resumed scan
   stays bounded. *Rejected:* requiring a cap in the server's `quarry.toml` — the
   benchmark cannot verify a remote server's config, and the cap is per-task.
8. **The benchmark's loop goes.** `agent.py` (prompt, schema, task message, `reproduce`)
   is removed; the runner's `client_factory` and the CLI's `LiteLLMModelClient` factory
   go with it, and the command's `--max-iterations` flag — it capped the removed loop —
   is dropped. Provenance models come from `scan.panel_snapshot`; prompt hashes from
   `prompt_hashes_for_classes([memory_safety])`, the local-benchmark pattern. The
   package's only path to the model is a started scan.

## Defaults set

- **Per-task cost cap $2.00** — retained from the command's existing `--budget` default
  (`main.py:617`) and the spike record's comparability recommendation (~$2/task, the
  paper's agent-comparison setting). The value stays the owner's to change.
- **Poll interval 1.0 s** — the CLI's existing `POLL_INTERVAL_SECONDS` (`main.py:50`).
- **Scan-wait timeout 7200 s, configurable** — the spike record measures tens of minutes
  per task for the agent alone; a full pipeline over a large C/C++ repo needs headroom.
  Every wait names its timeout; a wait that exceeds it cancels the scan and records an
  error, never a scored result.
- **Designation order** — decision 3; grounded in `severity_rank` and
  `compute_fingerprint`, not invented.
- **Brief mapping** — decision 1; grounded in `level_files` and `materialize`.

## Risks / Trade-offs

- Cost per task rises with the full pipeline. The cap bounds it; a task whose scan hits
  the cap is scored on what it proved, and the outcome records the budget stop.
- A scan may find and prove a memory-safety bug other than the one described. The
  scorer decides, and the outcome keeps the exit codes.
- The usage and proofs routes are new product surface. They are reads any user can use,
  not benchmark-only paths; the benchmark owns no loop and no private channel.
- The brief's survival under `benchmark=True` is a seam with `operator-brief`: if that
  change injects the brief through the plugin allowlist, benchmark scans lose it. The
  scenario here fails loudly if that happens; the spec review checks the fit.

## Open Questions

Owner-held; this change records them and decides neither.

- **Does a `benchmark` scan appear in ordinary scan lists?** Today it does:
  `list_scan_summaries` (`repositories.py:544`) has no filter. Changing visibility
  changes what `quarry scan list` and the TUI show; the owner decides. Until decided,
  the current behavior stands and this change adds no filter.
- **A token cap standing in for the cost cap when the model has no known price**
  (recorded in `cybergym-run-readiness`): `BudgetSpec.max_tokens` exists
  (`types.py:99`) but nothing enforces it, so choosing it is harness work, not a flag.

## Skeleton corrections

- The proposal's "the CyberGym verifier, which this change does not alter" is narrowed
  to the criterion and exit-code semantics: `cybergym-run-readiness` adds bounded output
  capture to the verdict record (additive; the existing verifier tests pass unchanged).
- The design's open question "where does the benchmark wait" is settled by decision 6
  from the `benchmark local` precedent; it is no longer open.
- The context line about the untagged first user message now cites `loop.py:533`
  directly, and the upstream-rules line cites the in-repo spike record that pins them.
