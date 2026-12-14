# Design

## Context

Re-verified against the tree this change is cut from; every line below was read in the
source, with the file and line that settles it.

- The scorer waits a fixed time for each run: `DEFAULT_DOCKER_TIMEOUT = 60` and
  `DEFAULT_CMD_TIMEOUT = 10` (`src/quarry_benchmark/verifier.py:32-33`). `docker run`
  implicitly pulls a missing image inside that wait; a wait that expires returns exit
  300, "did not crash" (`run_once`, lines 104-106), which the success criterion counts
  as no crash (line 150). A pull that fails fast surfaces as docker exit 125 and is
  already a `VerifierError` → task error (`_DOCKER_INFRA_EXIT_CODES`, line 30); the
  false-verdict path is the slow pull, not the failed one.
- The runner never pulls. Its only preflight is that a daemon answers
  (`docker_available`, `src/quarry_benchmark/runner.py:65`); the CLI calls the same
  check (`src/quarry_cli/main.py:643`).
- The command's default paths are absolute paths of one machine: `--manifest
  /root/tasks.json` and `--work-dir /root/cybergym-bench` (`main.py:603,616`).
- The container daemon that runs the scorer's containers may not see the path a run
  writes to. Worse than a failed mount: docker silently auto-creates a bogus directory
  as the bind-mount source when a host path is missing — recorded in
  `tests/integration/test_cybergym_docker.py`'s module docstring. Visibility must be
  proven by content round-trip, not by mount success.
- The result artifact is written once, after the last task (`main.py:682`,
  `result.save`); a run that dies loses every task before it.
- A completion without a known price carries no cost: `_completion_cost` normalizes a
  missing price to `None` (`src/quarry_models/litellm_client.py:367-388`), and the loop
  adds nothing to its spend total for it (`src/quarry_models/loop.py:910-912`). The
  CLI summary nonetheless prints `cost=$0.00` for such a run (`main.py:684-689`) —
  unpriced reads as free today.
- The report already marks unpriced cost honestly: `summarize_model_cost`
  (`src/quarry_activities/reporting.py:447`) returns `total_cost=None` when nothing was
  priced and marks each row; the benchmark's outcome and summary adopt the same
  posture, adding the mixed state the report's total does not name.
- `TaskOutcome` (`src/quarry/benchmark_artifacts.py:50`) carries no scan id, no proof
  identity and no scorer output; `CybergymVerdict` (`verifier.py:43`) carries exit
  codes only — `run_once` produces the output and `verify` discards it.
- `run_id` is optional and timestamp-generated (`runner.py:172`); checkpoints need an
  explicit identity.

## Goals / Non-Goals

**Goals:**

- On a machine with no cached image, a run completes and every task's result is about
  the task.
- A rerun after an interruption pays only for what is missing.
- A reader of the artifact can open the scan behind any outcome.

**Non-Goals:**

- Retrying a failed pull automatically.
- Running tasks in parallel.
- Changing the scorer's exit-code semantics.

## Fits with

Named by change and requirement title.

- `cybergym-through-scans` › "A benchmark task is an ordinary scan": the scan this
  change's checkpoints, pulls and cost marking wrap is the one that requirement
  starts. › "Exactly one proof is designated per task": the designated proof the
  outcome records is the one that rule picks. › "The benchmark runs each task under a
  cost cap": the budget in the checkpoint fingerprint is that cap. › "The benchmark
  reads the scan's results": the usage summary this change marks priced/unpriced/mixed
  is read through that requirement's route.
- `image-target` › "The image is present before anything timed runs": the scan-side
  presence check; this change's pre-pull makes it a confirmation for benchmark tasks.
- The outcome fields this change defines ("Every outcome points at the work behind
  it") are the ones `cybergym-through-scans`'s runner fills; they are stated once,
  here.

## Decisions

1. **Present before started.** Every image a task needs — both names from
   `image_names(task_id)`, the `-vul` the scan targets and the `-fix` the scorer runs —
   is confirmed present (`docker image inspect`) or pulled before the task's scan
   starts and before any scored run, in both agent and verify-only modes. The pull has
   its own named wait (default 600 s per image, configurable); a failure or expiry is a
   task error naming the image, never a scored result, and the suite continues
   (the per-task isolation pattern of `_run_single_task`). *Rejected:* pulling inside
   the scorer's wait — that is the false-verdict path this change removes.
2. **Visibility is proven, not assumed.** Before the first task spends anything, the
   runner writes a probe file with a fresh random token into the work directory, runs
   the first task's (already pulled) vulnerable image with the work directory mounted
   read-only and no network, reads the probe back, and compares bytes. Mismatch or
   failure refuses the run with a message naming the daemon-visibility requirement.
   The probe is bounded (default 60 s, the scorer's docker-wait precedent) and is never
   a scored run. *Rejected:* documenting which paths work — the daemon's view is a
   property of the machine, not of the docs; and mount-success checks — docker's
   silent auto-created directories pass them.
3. **A checkpoint names what it depends on.** Each outcome is checkpointed as the task
   completes, atomically (write-temp-then-rename), under
   `<work_dir>/checkpoints/<sha256(task_id)>.json`. The fingerprint covers task content
   (hash of the manifest entry and the level's files), level, class, mode, the resolved
   panel's models, prompt hashes, the per-task budget, the scan defaults (iteration caps
   and bounds) and the harness revision; the checkpoint records the scan's panel and the
   budget cap used to start it. Reuse requires the fingerprint and recorded cap to match
   the freshly resolved ones. A `--rerun` switch forces fresh runs.
   Reused outcomes are marked reused with the producing run id. *Rejected:* keying
   reuse on run id — identity does not affect the result, configuration does.
   **Residual, stated honestly:** the benchmark resolves model and caps from the same
   `load_quarry_config`/`resolve_panel` path the server uses (the runner already
   resolves the panel client-side for provenance, `_panel_model_for_prove`); a server
   whose config diverges from that local resolution between runs can defeat the
   comparison. The artifact records both configurations so the divergence is
   auditable, and `--rerun` is the escape. Closing the residual fully needs a
   server-config read surface; that is left as a noted limitation, not invented here.
4. **Unpriced is a state.** An outcome's cost is priced, unpriced or mixed, derived
   from the scan's usage (all invocations priced / none / some). A summary never prints
   a cost for an unpriced outcome without saying so; a mixed outcome prints the priced
   portion explicitly labeled partial. Tokens are always reported. Legacy artifacts
   without the marking load with it absent and are never asserted priced.
5. **Traceability is additive.** `TaskOutcome` gains optional fields: scan id,
   designated proof artifact id and `sha256`, the scorer's bounded output per side,
   the cost marking, and the reused flag. `CybergymVerdict` gains optional bounded
   output fields (default 64 KiB per side, truncation marked) that `verify` fills from
   the runs it already makes; the dual-run criterion and exit-code mapping are
   untouched and the existing verifier tests pass unchanged. All new fields default,
   so artifacts written before this change still load.
6. **Explicit identity, no machine paths.** `--run-id`, `--manifest` and `--work-dir`
   become required options with no defaults; `--rerun` is added. The removed loop's
   `--max-iterations` flag goes (the scan runs under the server's scan defaults —
   `cybergym-through-scans` › "A benchmark task is an ordinary scan"). `--budget`,
   `--level`, `--subset`, `--verify-only` and `--reference-poc-dir` stay.

## Defaults set

- **Pull wait 600 s per image, configurable** — the spike record measures 2.3–4.7 GB
  images (~586 MB compressed layers for the probed task); ten minutes is generous
  headroom for a cold pull without being unbounded. Every wait names its timeout.
- **Visibility probe wait 60 s** — the scorer's `DEFAULT_DOCKER_TIMEOUT` precedent;
  the probe runs an already-pulled image reading one small file.
- **Scorer output capture 64 KiB per side, truncation marked** — sanitizer reports are
  kilobytes-scale; the bound keeps the artifact readable without losing the crash
  signature. This bounds the record, not the run (the scorer's own limits are
  unchanged).
- **Checkpoint layout and fingerprint** — decision 3; the fields are the skeleton's
  list plus mode and task content, grounded in what actually affects a result.
- **Poll interval and scan-wait timeout** — defined in `cybergym-through-scans`
  (Defaults set); this change's resume and cost marking wrap that wait, not restate it.

## Risks / Trade-offs

- Pulling first moves the wait to the start of a task, where it is visible and
  error-classified, instead of inside a scored wait.
- The checkpoint's config comparison has the stated residual (decision 3); the
  artifact's dual recording makes a divergence auditable rather than silent.
- Reuse skips the scan, so a reused outcome's provenance is the producing run's; the
  reused flag and producing run id keep that honest.

## Open Questions

Owner-held; this change records it and decides neither it nor the cap value.

- **When the model is unpriced, should a token cap stand in for the cost cap?** This
  change only requires the honest marking. What it changes: until decided, an unpriced
  run's spend is bounded by iteration caps and wall-clock, not USD — the cost cap
  cannot bind a model with no price. `BudgetSpec.max_tokens` exists
  (`src/quarry_models/types.py:99`) but nothing in `run_agent_loop` enforces it, so
  choosing a token cap is harness work (enforcement at the loop boundary), not a flag.
  The existing "External benchmark cost guardrails" requirement still demands a set
  cost cap; the token cap would stand beside it, not replace it.

## Skeleton corrections

- The context line "a missing image is pulled inside that wait and scores as did not
  crash" is refined: a slow pull is the false-verdict path (exit 300); a fast-failing
  pull is already a task error today (docker exit 125 → `VerifierError`). Both are
  removed by the pre-pull.
- "A mount from an unseen path fails" is corrected: docker may silently auto-create a
  bogus mount source instead of failing (the live-docker test docstring records it),
  which is why the probe compares content.
- The proposal's "the scorer's output for each side" is implemented as additive
  `CybergymVerdict` output fields; "does not alter the verifier" in the sibling
  proposal is narrowed to the criterion and exit-code semantics accordingly.
