# Proposal

## Why

The local sandbox sets `RLIMIT_NPROC` to 64 inside the child, but that limit counts
processes for the real user ID machine-wide, not processes the sandbox adds. On any
account already running 64 or more processes, every sandboxed command that starts
another process fails with `Cannot fork` (exit 2) — an ordinary-looking failed run,
not a sandbox error. Measured on a busy development account: the real backend returns
`exit_code=2, stderr='sh: 0: Cannot fork\n'`, and eight integration tests fail this
way; CI is green only because its runner's account runs fewer than 64 processes.

## What Changes

- The local backend's process limit becomes the invoking user's current process count
  plus a fixed allowance — 64, the number already in the code, now one named constant
  (`NPROC_ALLOWANCE`). The cap stays kernel-enforced and bounds what the sandboxed
  command may add.
- The count is measured by a bounded, soft-limit-only fork probe running in a dedicated
  single-threaded helper process before the spawn; the computed number is handed to the
  child's `preexec_fn`, which only applies `setrlimit`.
- When the limit cannot be applied (the count cannot be measured, or the computed limit
  exceeds the inherited hard limit), the backend refuses before anything executes,
  raising `SandboxLimitError` with the cause named — never an ordinary `SandboxResult`.
- The requirement states plainly what the kernel does not enforce: the limit is not
  enforced for a privileged process, and a platform without the `resource` module
  behaves as it does today. No new refusal is added for privileged runs.
- CPU-time (10 s) and address-space (512 MB) limits are unchanged. The container and
  Kubernetes backends are unchanged. No new operator setting.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `sandbox-backends`: "Bounded, isolated execution" gains the process-limit semantics
  (count plus allowance), the fail-closed refusal, and the two plain statements; its
  time and network scenarios are kept word for word.

## Impact

- `src/quarry_activities/sandbox.py`: `_set_rlimits` and `LocalSubprocessSandbox.run`;
  new `SandboxLimitError` beside `ToolSecurityError`; the named allowance constant.
- New stdlib-only probe module `src/quarry_activities/nproc_probe.py` (the search with
  an injectable probe, and the helper script entry).
- Tests: new process-limit integration tests in `tests/integration/test_local_sandbox.py`
  (busy account, cap, refusal, CPU/AS regression); new unit tests in
  `tests/unit/test_sandbox_process_limit.py`; the eight busy-account integration
  failures pass on a busy account.
- No config surface, schema, or workflow change. Tier 2/3 backends untouched.
