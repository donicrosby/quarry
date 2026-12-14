# Proposal

## Why

In the Temporal UI a run is a bare UUID. `start_scan` and `start_diff_scan` start
the workflow with `id=scan_id`, so a scan, a diff scan and a benchmark run are
indistinguishable at a glance. A resume starts a second workflow
(`{scan id}-resume-{uuid}`) that nothing records, and the status and cancel
endpoints resolve `get_workflow_handle(scan_id)` — after a resume they address the
first, stopped run, not the resumed one. The job names should say what a run is,
and the endpoints should reach the run that is actually current.

## What Changes

- Workflow ids name the run: `quarry-scan-{scan id}` for a scan or diff scan,
  `quarry-test-{label}-{scan id}` for a benchmark run, and the run's base id with
  `-resume-{uuid}` appended for a resumed run.
- A scan records its current workflow id. The status and cancel endpoints resolve
  the current run through that one record, never by assuming the scan id is the
  workflow id; a scan recorded without a workflow id is still addressed by its scan
  id, so scans recorded before this change keep working.
- The workflow's own scan-id fallback derives the scan id from a prefixed workflow
  id instead of using the workflow id as the scan id.
- A benchmark start carries an optional task label and the local benchmark harness
  passes one. A missing label, or one that slugs to nothing, falls back to the
  unlabeled test id rather than refusing the run.
- Naming only. Agents stay activities; nothing changes about what a scan does, the
  stage order, resume-from-checkpoint semantics, cancellation recording, or the scan
  id (the key of every artifact, event and per-agent log).

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `scan-orchestration`: gains one requirement — workflow ids say what a run is (the
  three formats, the one resolution path, old scans). The existing requirements are
  untouched.
- `benchmarking-and-evaluation`: gains one requirement — benchmark runs carry their
  task label (label presence, the slug, the harness, the fallback). The existing
  requirements are untouched.

## Impact

- `src/quarry_server/routers/scans.py` (the three start sites, the status and cancel
  resolution, the resume handler records the id); `src/quarry_workflows/run_scan.py`
  and `src/quarry_workflows/diff_scan.py` (record the id when the scan row is
  created; the `run_scan` scan-id fallback); a new pure id module under
  `src/quarry_workflows/`; `src/quarry_server/schemas.py` and
  `src/quarry_client/client.py` (the label field and parameter);
  `src/quarry_cli/main.py` (the harness passes its label); unit and integration tests.
- No dependency change and no schema migration: the current workflow id is recorded
  in the scan's existing `metadata`. The scan id is unchanged.
- An instruction-file row is named in design.md; instruction files are approval-gated
  and applied at the landing, never by the build.
