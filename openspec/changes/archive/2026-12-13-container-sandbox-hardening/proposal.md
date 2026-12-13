# Proposal

## Why

The tier-2 container sandbox runs target-controlled code with only a memory cap and
network rules. Measured on the engine today: the container has no process limit of its
own (the host-wide cgroup limit is the only bound), its whole filesystem is writable,
it keeps the engine's default capability set, and `NoNewPrivs` is 0 — 200 of 200 forks
start, a write inside the container's own filesystem succeeds, raw sockets, `chown`
and `setuid` are allowed, and the image's eight setuid binaries can exercise root
privilege. A hostile proof payload can flood the worker host with processes, tamper
with the container's filesystem, and use privileges no proof needs.

## What Changes

- Add one requirement, "Container sandbox containment", to `sandbox-backends`: every
  `ContainerSandbox` run carries four kernel/engine-enforced walls — a process cap
  (`--pids-limit`), a read-only container filesystem with a writable work-dir mount and
  a writable, exec-capable temporary directory (`--read-only` + `--tmpfs /tmp`), an
  empty capability set (`--cap-drop ALL`), and no-new-privileges
  (`--security-opt no-new-privileges`).
- Fail closed: when the engine refuses a wall (docker CLI exit 125), the run fails with
  the engine's error named and nothing executes; never a fallback to an unhardened
  command.
- Narrow opt-outs: one constructor value turns one wall off, shaped like `memory_limit`;
  no new operator setting.
- The backend widens the per-run work-dir tree (`a+rwX`) before the run so the contained
  uid 0 can write without capabilities; the mount itself (path, rw) is unchanged.
- What stays true: the user remains uid 0; the memory cap and the network rules are
  unchanged; the canary rule (no raw socket while a canary is active) is preserved inside
  the empty capability set.
- Retire the two unit tests whose rationale the empty set removes; add red-first live
  proofs for each escape and green proofs that honest work still runs.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `sandbox-backends`: one ADDED requirement, "Container sandbox containment".
  "Bounded, isolated execution" is being modified by a sibling change and is untouched
  here; "Tier-level policy enforcement" is untouched.

## Impact

- Code: `src/quarry_activities/sandbox.py` — `ContainerSandbox` constructor,
  `_build_docker_cmd`, `run`, a new `SandboxEngineError`, a `DEFAULT_PIDS_LIMIT`
  constant, and the work-dir widening helper.
- Tests: `tests/unit/test_container_sandbox.py` (default argv, opt-outs, fail-closed,
  the two stale canary/raw tests); a new `tests/integration/test_container_containment_live.py`
  (red proofs and honest proofs on a real engine, skipped where no engine answers).
- Live modules that must stay green: `tests/integration/test_egress_policy_live.py`,
  `tests/integration/test_canary_proof_live.py`,
  `tests/integration/test_browser_worker_containment_live.py` (the last skips where its
  browser-capable image is absent).
- Named exclusions, accounted in the design: the CyberGym dual-run verifier
  (`src/quarry_benchmark/verifier.py`) and the local benchmark's compose launcher
  (`src/quarry_activities/target.py`) also build engine commands in which target code
  runs; both are outside this change's scope. The canary listener container
  (`src/quarry_activities/sandbox_exec.py`) runs Quarry's own service, not target code.
