# Design

## Context (read from the code)

On `main` the server starts every run with the scan id as the workflow id:
`start_scan` (`src/quarry_server/routers/scans.py:51`) sets `id=scan_id` (`:182`),
`start_diff_scan` (`:252`) sets `id=scan_id` (`:268`). `resume_scan` (`:189`) starts
a second workflow with `id=f"{scan_id}-resume-{uuid4()}"` (`:245`) and records that
id nowhere. `scan_status_sse` (`:288`) and `cancel_scan` (`:321`) both call
`temporal_client.get_workflow_handle(scan_id)` (`:295`, `:327`), so after a resume
they address the first, stopped run. `benchmark=body.benchmark` (`:173`) is the only
benchmark marker that reaches the workflow (`RunScanInput.benchmark`,
`src/quarry_workflows/run_scan.py:522`, which turns integrations off and forces the
active context-injector plugin list empty); no task name reaches the server. The
workflow's scan-id fallback is
`scan_id = scan_input.scan_id or workflow.info().workflow_id`
(`src/quarry_workflows/run_scan.py:597`).

The scan row is created by the workflow's first `persist-scan-state` with operation
`create_scan_if_missing` (`run_scan.py:744`, `diff_scan.py:97`, handled at
`src/quarry_activities/repo.py:163`), not by the start handler. `Scan.metadata`
(`src/quarry/schemas.py:1043`) is a free-form dict serialized inside the row's
`scan_json`; `update_scan_metadata` merges keys
(`src/quarry_persistence/repositories.py:260`, `{**scan.metadata, **metadata}`).
`StartScanRequest.benchmark` is at `src/quarry_server/schemas.py:43`;
`QuarryClient.start_scan` takes `benchmark` (`src/quarry_client/client.py:59`) and
sends it (`:71`). The local benchmark harness starts its scan with `benchmark=True`
and no label (`src/quarry_cli/main.py:845`), then polls `get_scan_status` (`:855`);
a status error event is non-terminal, so the poll loop retries. CyberGym task ids are
`arvo:<digits>` / `oss-fuzz:<digits>` (`src/quarry_benchmark/cybergym.py:38`), so a
label drawn from a task id contains a colon.

## Where the id functions live

A single pure module, `src/quarry_workflows/ids.py`, holds the id functions:
`scan_workflow_id(scan_id)`, `test_workflow_id(scan_id, label)`,
`resume_workflow_id(base_id, resume_token)`, `without_resume_suffix(workflow_id)`,
`scan_id_from_workflow_id(workflow_id)` (the inverse), and `slugify_label(label)`.
The module performs only string and regular-expression operations; it imports no
I/O, no clock, and no `uuid` (the resume token is passed in by the caller). It is
therefore importable from sandboxed workflow code — the inverse is used by the
workflow's own fallback — and from the server.

Chosen beside the workflow code because the inverse must be reachable from inside
the sandbox, and a pure module satisfies the sandbox's no-I/O rule. Rejected: a
server-only module (workflow code cannot import the server package, which pulls in
FastAPI and I/O); generating the resume token inside the module (a `uuid4()` call
is non-deterministic and must stay in the server handler, outside the workflow).

## The id formats and the slug rule

- Scan and diff scan: `quarry-scan-{scan id}`.
- Benchmark run with a usable label: `quarry-test-{slug(label)}-{scan id}`.
- Benchmark run with no usable label: `quarry-test-{scan id}`.
- Resumed run: the run's base id with `-resume-{uuid}` appended.

The slug rule (`slugify_label`): lowercase the label; map every character outside
`[a-z0-9-]` to `-` (this covers `:`, `~`, `_`, `/` and any other character); collapse
each run of `-` to one; strip leading and trailing `-`; truncate to 64 characters
and strip any trailing `-` the cut exposes. A label that slugs to the empty string
is dropped. `arvo:47101` slugs to `arvo-47101`; `oss-fuzz:42535201` to
`oss-fuzz-42535201`.

Chosen as a total rule (any non-allowed character maps to `-`) so no input is
undefined. Rejected: replacing only the four named characters (leaves every other
character's behavior unspecified); rejecting a non-slug label (an older client or
an arbitrary task name must still start a run). The 64-character bound keeps ids
readable in the UI; task ids are far shorter, so the bound never truncates a real
task label.

## Whether the label may be omitted

Yes. When `benchmark` is true and no label is supplied — or the label slugs to
nothing — the id falls back to `quarry-test-{scan id}`; the run is never refused.
An older client that sends `benchmark=True` without a label keeps working.

Chosen for backward compatibility. Rejected: requiring a label and returning 422
when it is absent (breaks every existing benchmark caller).

## Where the current workflow id is recorded

In the scan's existing `metadata`, under a `workflow_id` key. No schema migration:
the row already serializes the whole `Scan` model, and `metadata` is the established
place for run facts (`scan_kind`, `current_stage`, `repo_path` live there). The first
run records `workflow.info().workflow_id` (a deterministic read) in the `metadata` of
the `Scan` it builds for `create_scan_if_missing`, in both `run_scan.py` and
`diff_scan.py`. The resume handler records the resumed id with `update_scan_metadata`
after the resumed workflow starts (the row exists by then). Because
`create_scan_if_missing` is a no-op when the row already exists, a resumed run never
overwrites the id the resume handler recorded.

Chosen over a dedicated column: a column needs a migration and a model change for a
value that is already metadata-shaped, and the merge semantics of
`update_scan_metadata` mean other writers never clobber the key. Cost: one metadata
key, and the status endpoint gains a scan-row read it did not previously do.

## How endpoints resolve the current run

One helper in `src/quarry_server/routers/scans.py`, `_current_workflow_id(scan_id,
repository)`, is the single resolution path used by both `scan_status_sse` and
`cancel_scan`:

1. Load the scan row. If it exists and `metadata["workflow_id"]` is a non-empty
   string, return it — the record is the one truth.
2. If the row exists but has no recorded id, return the scan id — a scan recorded
   before this change used its scan id as its workflow id, so it is addressed exactly
   as today.
3. If there is no row yet, return `scan_workflow_id(scan_id)` — a new scan's first id
   is computable, so status works in the window between start and the first persist.

Chosen over the alternatives: always falling back to the scan id (a new scan's status
would report not-found until its first persist lands — a regression for every fresh
scan); trying both the recorded and the prefixed handle (two resolution paths and an
extra round-trip). Known limit: a labeled benchmark run's id is not computable before
its row exists, so in that short window its status stream can report not-found; the
polling consumers (the CLI and the harness) treat that as non-terminal and recover
once the row is created. Cancel already requires the row (404 without one), so its
behavior there is unchanged.

## The resume base id

The resume handler resolves the current id, strips any existing `-resume-{uuid}`
suffix with `without_resume_suffix`, and appends one fresh suffix:
`resume_workflow_id(base, str(uuid4()))`. A resume of a resumed run therefore carries
a single suffix, never a stack — matching today's semantics, where the resume id is
always built from the scan id. For an old scan the resolved id is the bare scan id, so
the resumed id is `{scan id}-resume-{uuid}`, exactly today's format.

Chosen over recomputing the base from the scan id plus a benchmark flag (that would
need the label stored separately); stripping the recorded id reuses the one truth.
Rejected: stacking suffixes (diverges from today's resume semantics).

## The inverse on unknown ids

`scan_id_from_workflow_id` strips a known prefix, strips a trailing `-resume-{uuid}`
suffix, and for the test format splits the trailing UUID from the label. A bare UUID,
a foreign string, or anything carrying none of the known prefixes is returned
unchanged; a test-format remainder with no trailing UUID is also returned unchanged.
The split is UUID-anchored because server scan ids are UUIDs: the trailing 36-character
UUID is always the scan id, even when the label itself contains UUID-shaped text.

Chosen to fail safe (pass through) rather than raise, so direct starts and old ids
keep working. Rejected: raising on an unknown id; maintaining a reverse map (state).

## The workflow's own fallback

`run_scan.py:597` becomes `scan_id = scan_input.scan_id or
scan_id_from_workflow_id(workflow.info().workflow_id)`. A direct start that supplies a
prefixed workflow id and no `scan_id` derives the scan id through the inverse, so
artifacts, events and per-agent logs stay keyed by the scan id, never by the prefixed
workflow id. `RunDiffScanInput.scan_id` is required, so the diff workflow has no
fallback to change.

## Where the requirement lives

Two ADDED requirements, split by concern, each naming the other:
`scan-orchestration` › `Workflow ids say what a run is` owns the three formats, the one
resolution path and old scans; `benchmarking-and-evaluation` › `Benchmark runs carry
their task label` owns label presence, the slug, the harness and the fallback, and
defers the id format to the orchestration requirement. Neither restates the other's
rule. Both are ADDED because no requirement names the workflow id or the label today;
no existing requirement is modified.

Chosen over a single requirement: the format/resolution is orchestration, the
label/harness is benchmarking, and the split keeps each requirement well under the
length bound. Rejected: one mega-requirement (mixes harness wiring into orchestration
and pressures the length bound).

## Child workflows and other workflows

`CommitStageWorkflow` is registered (`src/quarry_worker/main.py:28`) but never started:
`execute_child_workflow` appears only in its module docstring
(`src/quarry_workflows/commit_stage.py:11`), and no call exists in `src/`. There are no
child workflows to rename. `ReconWorkflow` naming is untouched; agents remain
activities inside the scan workflow. A per-agent child-workflow naming scheme is out
of scope and waits for a change that makes each agent loop its own child workflow.

## Invariants preserved

The scan id stays the key of every artifact, event and per-agent log; workflow code
stays pure (the id module is pure and `workflow.info()` is a deterministic read); a
resumed scan resumes from its checkpoint as today; cancellation is recorded as today;
no dependency file changes.

## Instruction-file row

Applied at the landing under the approval flow for instruction files, never by the
build. In `AGENTS.md`, under "Temporal rules", after the line
`- All DB writes from workflows go through \`persist-scan-state\` activity.` add:

`- Workflow ids name the run (\`quarry-scan-{scan id}\`, \`quarry-test-{label}-{scan id}\`, base id + \`-resume-{uuid}\`); a scan records its current workflow id in \`metadata\`, and the status/cancel endpoints resolve through it, falling back to the scan id for scans recorded without one.`
