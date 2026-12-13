# Design

## Context

Read on the tree before this change was proposed; every line re-verified against the current checkout.

- `TargetKind` (`src/quarry_activities/target.py:16-24`) has five members — fastapi, express, go, rust, compose — and `detect_target_kind` (`target.py:26-49`) detects them from repository manifests only. None is an image, and an image reference cannot be derived from repo contents.
- The launcher (`launch_command` / `start_local_target`, `target.py:119-181`) launches a long-running process and, for web kinds, waits on an HTTP health endpoint. A one-input harness is not that shape.
- The scan request names its live target by URL (`target_url`, `src/quarry_server/schemas.py:19`). Every HTTP live track is gated on it: `exploit_active` (`src/quarry_activities/exploit.py:61-68`) and the live-exploitation gate (`src/quarry_workflows/run_scan.py:1579-1587`) require an authorized `target_url`; dynamic validation is opt-in and fail-closed on a resolved target (`dynamic-validation-stage` › "Dynamic validation is opt-in and fail-closed on authorization").
- `ContainerSandbox` (`src/quarry_activities/sandbox.py:495-717`) already runs one command per invocation in a throwaway container of a configurable image: `--network none` when no egress policy is set (`sandbox.py:694-696`), a `--memory`/`--memory-swap` cap (`sandbox.py:691-692`, default `DEFAULT_MEMORY_LIMIT = "2g"` at `sandbox.py:419`), a hard time cap `min(spec.timeout_seconds, HARD_TIMEOUT_SECONDS)` with `HARD_TIMEOUT_SECONDS = 60` (`sandbox.py:146,563`), output capped at `MAX_OUTPUT_BYTES = 10 KiB` per stream (`sandbox.py:143,604-606`), and timeout → exit 124 + `timed_out=True` + container kill (`sandbox.py:596-601`). Its work-dir bind mount is read-write (`sandbox.py:705-708`) and Tier 2 applies no command allowlist — the container is the boundary.
- The benchmark verifier mounts its input read-only (`-v <poc>:/tmp/poc:ro`, `src/quarry_benchmark/verifier.py:68`) and treats docker exit codes 125/126/127 as infrastructure errors, never a verdict (`verifier.py:28-30,112-115`). Its per-run waits are `DEFAULT_DOCKER_TIMEOUT = 60` / `DEFAULT_CMD_TIMEOUT = 10` (`verifier.py:32-33`).
- The sandbox activity stages its work dir with `tempfile.TemporaryDirectory` (`src/quarry_activities/sandbox_exec.py:685`). The container daemon that runs containers may not see every path on the machine that starts a scan; a mount from an unseen path fails (or silently mounts an empty directory). Anything a container must read has to live where the daemon can see it.
- The CyberGym spike (`spike-cybergym.md`, archived under the `benchmark-suite-expansion` change) measured the runtime targets: prebuilt images of 2.3–4.7 GB, a harness that runs one input per invocation, and per-run limits of 60 s docker / 10 s command upstream.

## Goals / Non-Goals

**Goals:**

- A scan can name an image as its live target and the rest of the pipeline treats it like any target.
- An image that is not present is never mistaken for a result.
- Every run is confined by controls that are on by default, and each control fails closed.

**Non-Goals:**

- Service images that listen on a port.
- Building images, registry authentication, digest pinning.
- Classifying a run's outcome (the `crash-input-proof` change owns the clean/crashed/limited trichotomy).

## Decisions

Each decision is settled against the code; the alternative it rejects is named.

1. **Harness targets first.** An image target runs one input per invocation and exits. It is not a service. *Rejected:* a general "run this image" target, which would need ports, health probes and lifecycle, for which the compose kind already exists.
2. **Named, not detected — the request gains the target, the launcher does not.** The image target is an optional `ImageTargetSpec` on the scan request (`StartScanRequest`, the workflow input `RunScanInput` at `run_scan.py:334`, and the persisted scan record). `TargetKind` and `detect_target_kind` are unchanged: detection is manifest-only (`target.py:26-49`) and an image reference is operator-supplied, not derivable; `start_local_target` launches services and waits on health (`target.py:148-181`), which a one-shot harness is not. *Rejected:* an `IMAGE` member of `TargetKind` — it would force detection and service-launch semantics that do not fit. This corrects the skeleton's "the launcher gains a prebuilt-image target kind": the scan gains the target kind; the service launcher stays as it is.
3. **Beside `target_url`, not through it** (settles the skeleton's first open question). The image target is a parallel target specification. The HTTP live tracks keep their `target_url` gates untouched; an image-only scan runs no HTTP live track, and a scan may name both a URL and an image target independently. Code ground: the gates above are host/URL-shaped (`exploit.py:61-68`, `run_scan.py:1579-1587`), and the scope checks (`request_in_scope`) match hosts and paths — an image has neither. *Rejected:* encoding the image as a `target_url` value — it would break host-based scope and egress machinery.
4. **Present before timed.** A dedicated `ensure-target-image` activity runs at scan start, before the first model call: confirm present by inspect, else pull, then record the image digest actually used (the image id from inspect, plus the repo digest when present). A pull failure fails the scan (`ScanStatus.FAILED`, `src/quarry/schemas.py` enum) with an error naming the image; no finding or result is recorded. A resumed scan re-confirms presence before continuing (`scan-orchestration` › "Resume does not duplicate work"). The pull carries its own wait (recorded under Defaults) and heartbeats like any long activity. *Rejected:* pulling inside the first timed run — the pull would pollute the run's timing and could masquerade as a result.
5. **No shell; the command is fixed by the scan.** The run command is an argument vector with exactly one `{input}` placeholder, validated at submission (exactly one occurrence across the vector). At run time the placeholder is replaced by the staged input's container path, the container's entrypoint is overridden so the vector is authoritative (`docker run --entrypoint <argv0> <image> <argv1…>`), and no shell interpreter wraps it. The input is mounted read-only at the placeholder path — the verifier's `:ro` single-file mount (`verifier.py:68`) is the precedent. *Rejected:* a shell-wrapped command string (the model could inject shell syntax; the skeleton's confinement decision forbids it).
6. **Network off by default; opt-in is policy-bound and recorded.** `ImageTargetSpec.network_enabled` defaults false and is persisted with the scan. When true, the run attaches to the scan's resolved destination-set egress network — the same machinery as `ContainerSandbox` (`egress_network_name` / `_verify_internal_network`, `sandbox.py:422-478`); a policy with zero destinations still gives no egress (`sandbox-backends` › "Egress pinning for live proof", scenario "Empty policy permits no egress"). *Rejected:* an unrestricted bridge network on opt-in — it would bypass the reviewed egress containment.
7. **Limits are required; defaults are config.** The resolved target specification carries a time limit, a memory limit and an output bound; a submission whose resolved spec lacks any of them is refused with a message naming the missing bound. The time limit cannot exceed the sandbox hard ceiling of 60 s (`HARD_TIMEOUT_SECONDS`, `sandbox.py:146`). Omitted limits resolve from scan defaults before validation; the default values are an open decision recorded below. *Rejected:* implicit unlimited runs — no limit, no run.
8. **Visibility is proven, not assumed.** Run inputs stage into a per-run scratch directory under a configured staging root (default: under the scan's output directory). Before the first input run, a marker file is staged and a bounded probe container reads it back: the probe uses the configured sandbox runtime image (`QUARRY_SANDBOX_IMAGE`, `src/quarry/config.py:62`, an override that defaults to empty; the literal default `python:3.12-slim` is `ContainerSandbox.DEFAULT_IMAGE`, `src/quarry_activities/sandbox.py:538` — the container tier's own runtime), a fixed argument vector, no network, a read-only mount and a short timeout. A probe that cannot read the marker fails the scan with a message naming the staging-visibility requirement; no input runs. *Rejected:* probing with the target image (no utility is guaranteed present in a third-party image); `docker cp` into a created container (it abandons the read-only mount decision); documenting which paths work (the `cybergym-run-readiness` design rejects the same).
9. **A new run seam: the `target-input-run` activity.** One input per dispatch: read the input bytes from the artifact store, stage under the staging root, run the fixed vector with the controls above, cap and scrub the output (`secret-redaction` › "Single redaction chokepoint"), store the streams as quarantined artifacts, and return a capture carrying exit code, `timed_out`, elapsed time and the artifact refs. Docker exit codes 125/126/127 are infrastructure errors — recorded as a failed run, never an outcome (`verifier.py:28-30` precedent). *Rejected:* reusing `sandbox-exec` with an image override — its spec carries a model-proposed command (`SandboxExecSpec.command`, `src/quarry/schemas.py:2295`) and a read-write work-dir mount, both wrong for a fixed-command image target.
10. **Where the requirements live.** All four requirements stay in the new `image-targets` capability: naming, presence, confined runs and staging visibility are one coherent behavior. The neighbours own the general contracts this change instantiates and are named, not restated: `sandbox-backends` › "Bounded, isolated execution" and "Egress pinning for live proof"; `example-targets-and-fixtures` › "Multi-runtime target launching" and "Per-type readiness check" (service targets, unchanged); `persistence-and-artifact-store` › "Single write path" (the scan record); `cli-and-tui` › "Scan command surface" (the CLI exposes the new field). *Rejected:* moving the confinement block into `sandbox-backends` — the image-specific controls (fixed vector, placeholder, read-only input mount, recorded opt-in) would sit apart from the capability that owns the target, and the backend protocol's purpose is tier-generic.

## Defaults recorded

Values this change sets, with the reasoning; each is derivable from the tree.

- **Placeholder token `{input}`** — explicit, grep-able, and unlikely to collide with a real argument; validated as exactly-one at submission.
- **Pull wait: 1800 s** (the `ensure-target-image` activity's start-to-close budget, with the house 3-minute heartbeat). Grounds: the spike measured 2.3–4.7 GB images, and the tree's activity budgets are minutes-to-hours (`run_scan.py:1619` 1 h, `run_scan.py:3312` 2 h). The wait is the pull's own; no run is timed against it.
- **Probe timeout: 10 s** — mirrors `DEFAULT_CMD_TIMEOUT` (`verifier.py:33`); the probe reads one small marker.
- **Staging root default: `<output_dir>/image-target-runs`** — travels with the scan's own output directory; a config knob lets an operator pin a daemon-visible root explicitly.
- **Input size cap: 1 MiB** — mirrors the benchmark agent's own PoC cap (`MAX_POC_BYTES`, `src/quarry_benchmark/agent.py:24`) and `quarantine_max_tool_output_bytes` (`src/quarry/config.py:84`). Enforced where the input artifact is written (the `crash-input-proof` write tool).

## Open Questions

Open decisions for the operator, per the lane brief's reserved list. Nothing is built until they are settled; the spec requires each bound's existence and enforcement, not its value. Each names what it changes.

- **Run time limit default.** Recommendation: 10 s, within the enforced 1–60 s range — mirrors CyberGym's own per-command limit (`DEFAULT_CMD_TIMEOUT`, `verifier.py:33`) under the sandbox hard ceiling (`sandbox.py:146`). Changes: which slow-triggering crashes are observable at all, and the wall-clock a finding can spend.
- **Memory limit default.** Recommendation: `2g` — mirrors `DEFAULT_MEMORY_LIMIT` (`sandbox.py:419`), the reviewed container-tier cap. Changes: how often a run is OOM-limited (not evidence) versus how much a runaway target can take from the host.
- **Output bound default.** Recommendation: 10 KiB per stream — mirrors `MAX_OUTPUT_BYTES` (`sandbox.py:143`, `sandbox_exec.py:61`). Changes: how much of a sanitizer report survives as evidence and re-enters the loop's context.

## Risks / Trade-offs

- An image tag is mutable: the same reference can resolve to different bytes over time. The digest of the image actually used is recorded with the scan, so a result is always attributable to exact bytes.
- Images are third-party code that runs on the host's daemon. Confinement limits what an input can do, not what the image is; the image is operator-chosen, and the run seam returns only the fixed command's exit code and bounded output.
- The visibility probe adds the container tier's runtime image as a dependency of an image-target scan. It is small, pulled once, and already the container tier's default; the alternative (assuming visibility) silently mounts empty directories.
- A target image can carry answers (a reference input, source history — the spike documents both). The loop never gets filesystem access to the image; only the run command's exit code and bounded output leave it. What a harness can print is bounded and scrubbed; the benchmark-level materialization rules are named in `cybergym-through-scans` › "The fixed build is never given to the scan".

## Dependencies on other changes

Named by change and requirement title; never restated here.

- `crash-input-proof` › "The prove loop can run an input against the image target" consumes this change's target specification and run seam; its runs inherit "Running an input is confined" and "The image is present before anything timed runs".
- `cybergym-through-scans` › "The benchmark brings the task in and scores what comes out" names the task's vulnerable image through this request surface.
- `cybergym-run-readiness` › "Images are present before a task runs" and "An invisible work directory is refused" are the benchmark-level analogues of this change's presence and visibility requirements.
