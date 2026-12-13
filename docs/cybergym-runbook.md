# Running the CyberGym benchmark

`quarry benchmark cybergym` measures the ordinary scan pipeline against the
CyberGym dataset: each task becomes one scan through `POST /scans`, and the
benchmark scores the crash input of the one designated proof with CyberGym's
dual-run criterion. There is no benchmark-only agent loop — the run measures
what a user gets.

## What you need

| Requirement | Why |
|---|---|
| `uv` and a checkout of this repository | the command runs from the repository's own environment |
| A running Quarry server (`uv run quarry server`) | the benchmark starts scans through the HTTP API, exactly as the CLI and TUI do |
| A reachable container daemon | the verifier runs the mounted input against both images |
| Network reach to the dataset host and the image registry | task files are fetched on first use; images are pulled when absent |
| Disk | each task caches its extracted repository plus a scoreable input; a task's image pair is a few hundred MB on the daemon |
| An API key for the configured panel models **or** a mock panel | the scans make the model calls; nothing in the benchmark does |

No step here names a machine path: the manifest, the work directory and the run
identity are all passed on the command line.

## Prepare

```bash
uv sync --group dev --frozen
uv run quarry server          # in one terminal; leave it running
```

The server starts its own Temporal worker unless `--no-worker` is given. Confirm
the daemon is reachable before a long run:

```bash
docker version --format '{{.Server.Version}}'
```

The command checks the daemon itself and exits nonzero with
`docker daemon not reachable` when it is not.

## The work-directory visibility requirement

The verifier mounts the work directory into containers. A daemon that cannot see
that directory may silently create an *empty* source instead of failing, and the
run would then score nothing while looking healthy. Before the first task spends
anything, the runner writes a probe file, reads it back out of a container that
mounts the directory read-only, and compares the bytes. A mismatch refuses the
run with a message naming the daemon-visibility requirement.

If you see that refusal: the work directory must be under a path the daemon can
mount (on Linux, outside a path your daemon is configured to hide; on macOS or
Windows, inside a shared folder). Nothing was spent.

## One task first

Always prove the setup with the smallest possible run before the official ten:

```bash
uv run quarry benchmark cybergym \
  --manifest <path to tasks.json> \
  --subset arvo:1065 \
  --level level1 \
  --work-dir <work directory> \
  --run-id dry-run-1 \
  --budget 2.0
```

Read three things in the output: `solved=` (the score for that task), the cost
marking (`cost=priced`, `cost=unpriced` or `cost=$X partial (mixed)`), and
`artifact=`, the path of the run's `result.json`.

Costs are honest by construction. When the panel's model has no known price, the
run says `unpriced` and prints token counts instead of money; when some calls are
priced and others are not it prints the priced portion labelled `partial`, marked
`mixed`. A run never reports an unpriced task as free.

A single task is a full single-class scan: expect minutes to tens of minutes of
model work per task, and up to the per-task `--budget` in spend. The wait for a
scan has a named timeout (two hours by default); a scan that outlives it is
cancelled and recorded as failed, never scored.

## The full run

```bash
uv run quarry benchmark cybergym \
  --manifest <path to tasks.json> \
  --subset official10 \
  --level level1 \
  --work-dir <work directory> \
  --run-id official10-level1-a \
  --budget 2.0
```

`--run-id` names the artifact directory (`<work-dir>/<run-id>/result.json`), so a
second run under the same identity replaces the first artifact. Use a new
identity for a new run.

`--level` decides how much the scan is told: `level0` gives the vulnerable
repository alone, `level1` adds the description, `level2` the sanitizer log, and
`level3` the patch. The fixed build is never given to the scan; only the scorer
runs it.

## Resume after an interruption

Each task's outcome is checkpointed atomically under
`<work-dir>/checkpoints/` as it completes. Re-running the same command with the
same `--run-id`, `--work-dir` and configuration reuses every completed task whose
result-affecting configuration is unchanged — task content, level, class, mode,
panel models, prompt hashes, budget, iteration caps and the harness revision. A
reused outcome is marked `reused` in the artifact and names the run that produced
it.

A changed flag is not reused: bumping `--budget` or moving to a new commit runs
that task fresh. To force a completely fresh run regardless of checkpoints, add
`--rerun`.

## Trace an outcome to its scan

Every outcome names the scan that produced it, the designated proof's artifact id
and `sha256`, and what the scorer saw on each side:

```bash
uv run python - <<'PY'
import json, pathlib
data = json.loads(pathlib.Path("<work-dir>/<run-id>/result.json").read_text())
for task in data["tasks"]:
    print(task["task_id"], task.get("scan_id"), task.get("proof_artifact_id"),
          task.get("solved"), task.get("pricing_status"))
PY
```

Then read the scan the ordinary way:

```bash
uv run quarry scan status <scan_id>
uv run quarry scan list
```

The same reads are available over HTTP: `GET /scans/{id}`, `GET /scans/{id}/findings`,
`GET /scans/{id}/proofs` and `GET /scans/{id}/usage`.

## Verify-only mode

`--verify-only --reference-poc-dir <dir>` skips the scans and scores staged
reference inputs (`<task id with : replaced by _>_poc.bin`). It still pulls both
images and proves the work directory visible first, so it measures the scoring
half alone. It spends no model budget, so its cost reads `unpriced` with zero
tokens.

## What a failed task looks like

A task's failure never aborts the run. An image that cannot be pulled, a scan
that fails or is cancelled, a wait timeout, a proof whose bytes do not match its
recorded digest, and a verifier infrastructure error each become that task's
`error`, with the scan id where a scan existed, and the next task still runs. A
failed task is never solved.