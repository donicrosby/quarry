# Design

## Context

See proposal.md — Why for the motivation. The current state, read from the tree:

- `_set_rlimits` (`src/quarry_activities/sandbox.py:213`) runs as `preexec_fn` and sets,
  in the child, `RLIMIT_CPU = (10, 10)` (line 219), `RLIMIT_AS = (512 MB, 512 MB)`
  (line 221) and `RLIMIT_NPROC = (64, 64)` (line 223). It is used once:
  `LocalSubprocessSandbox.run` (line 321) passes it at line 365. The container and
  Kubernetes backends never call it. Tier 1 is "wiring/correctness tests only;
  production containment is Tier 2/3" (module docstring).
- `RLIMIT_NPROC` caps the process count of the real user ID machine-wide; the kernel
  refuses a fork with `EAGAIN` once that total reaches the limit (`fork(2)`,
  `setrlimit(2)`). Set in the child after the fork, the child starts and its first fork
  fails when the account is already at or above the limit.
- Activities run in a thread pool: `ThreadPoolExecutor(max_workers=10)` at
  `src/quarry_worker/main.py:30` and `src/quarry_server/app.py:47`. The `subprocess`
  documentation warns: "The preexec_fn parameter is NOT SAFE to use in the presence of
  threads in your application. The child process could deadlock before exec is called."
- The module's own error, `ToolSecurityError`, is defined at `sandbox.py:68`;
  `EgressPolicyError` is imported from `quarry/egress.py:54` because it is shared across
  tiers. `sandbox_exec_activity` does not catch backend errors: a pre-execution refusal
  propagates out of `run()` and fails the activity loud (the same path
  `EgressPolicyError` takes at `sandbox.py:344`).

**The home, confirmed.** "Bounded, isolated execution"
(`openspec/specs/sandbox-backends/spec.md:23`) is the only requirement that speaks for
the local backend's resource limits. `proof-and-sandbox-execution` holds environment
rules (env allowlists, env-profile resolution, arg filtering, env-dump redaction,
scratch and attempt rules) — no resource limits. `fuzzing-harness` classifies rlimit
deaths (`RLIMIT_CPU` / `RLIMIT_AS` signals) as boundary outcomes; this change leaves
CPU and AS untouched, so that classification is unchanged. A grep of `tests/` finds no
test naming `RLIMIT_NPROC`.

## Measured evidence

Every figure below was measured in the authoring environment (non-root uid; inherited
`RLIMIT_NPROC` soft = hard = unlimited) and is reproducible by the method named. A
measurement is evidence about the machine that produced it, not a promise about
another.

- **Fork under limit 64 is refused.** Setting soft `NPROC` to 64 and forking fails with
  `EAGAIN`. Through the real backend on main: `sh -c "echo fork-ok | cat"` returns
  `exit_code=2, stdout='', stderr='sh: 0: Cannot fork\n'` — an ordinary failed run.
- **The visible count is not the kernel's count.** The probe search finds about
  1388–1405 processes for the account machine-wide; only 6 are visible in this
  container's `/proc` PID namespace. Counting the visible ones and adding 64 gives a
  limit that still fails. The request's own measurement in a different container found
  about 1370 machine-wide with 53 visible — the same shape. Direct `/proc` counting is
  therefore rejected as the measurement method.
- **The probe search works and is cheap.** Raising the soft limit until a fork succeeds
  (bracket by doubling, then bisect) finds the count in 16 probes, 1.6–3.1 ms.
- **The cap holds at count + 64.** With the limit set to the found count plus 64, a
  forking child starts 63 live children and the next fork is refused with errno 11
  (`EAGAIN`); the ±1 is drift between the measurement and the run.
- **The hard limit is a one-way valve.** After lowering hard to 64, raising it to 128
  fails: `ValueError: not allowed to raise maximum limit`. Probes must touch only the
  soft limit.
- **The count drifts.** Spread 17 across six samples over about 13 s; spread 14 across
  ten samples at 0.2 s over about 2 s. Processes of the account start and exit while
  the measurement runs.
- **The integration red on main.** 8 failed / 16 passed across
  `tests/integration/test_sandbox_env_injection.py` (2:
  `test_printenv_via_shell_is_redacted`, `test_env_dump_redaction_preserves_exit_code`)
  and `tests/integration/test_vulnerable_cli.py` (6).
- **Import cost.** Importing `quarry_activities.sandbox` takes about 321 ms; the
  package `__init__` imports diff/repo/reporting. A stdlib-only file executed by path
  avoids both costs.

## Goals / Non-Goals

**Goals:**

- A sandboxed command works on any account load, whatever else the invoking user runs.
- The cap stays kernel-enforced and means what the sandboxed command may add.
- A limit that cannot be applied refuses the run before anything executes, with the
  cause named — never dressed up as the command's exit code or stderr.
- The proofs make the condition true themselves; they do not depend on host busyness.

**Non-Goals:**

- The container and Kubernetes backends (fixed by the request: scope is the local
  backend).
- Any new operator setting; the allowance is one named constant.
- A new refusal for privileged runs — the gap is stated, not widened (fixed by the
  request).
- Changes to the CPU-time or address-space limits, to CI limits, or to tests that
  would make them expect the failure.

## Decisions

### D1. The limit is count plus allowance; the allowance is one named constant

`NPROC_ALLOWANCE = 64` in `sandbox.py` — the number already at line 223. The child's
limit is `measured count + NPROC_ALLOWANCE`, applied as `(limit, limit)` (both soft and
hard). Where the inherited hard limit is unlimited on the machines this lane targets, a
child holding `(soft=limit, hard=inherited)` could raise its soft limit back to hard
without privilege and fork without bound; pinning the hard limit makes the allowance a
cap rather than a starting point. The kernel refuses forks once the account total reaches
the limit, so the sandboxed subtree may add at most the allowance, within drift (D6).

Alternatives rejected: dropping the limit (no containment); a timer that counts
processes (not kernel-enforced, racy); raising the limit in CI or skipping tests (fixes
the symptom, not the product); a larger fixed constant (still breaks on a busier
account). Fixed by the request: the cap stays kernel-enforced and means what the
sandboxed command may add.

### D2. The probes run in a dedicated single-threaded helper process, before the spawn

`run()` spawns a stdlib-only helper — the new module
`src/quarry_activities/nproc_probe.py`, executed as a script by file path — which runs
the search and prints the count (or the refusal cause). The parent computes the limit
and hands the number to the child's `preexec_fn`, which only calls `setrlimit`.

- **Why not inside `preexec_fn`:** the `subprocess` documentation warns the parameter
  is NOT SAFE in the presence of threads (the child could deadlock before exec), and
  activities run in a `ThreadPoolExecutor` (`quarry_worker/main.py:30`,
  `quarry_server/app.py:47`). A multi-fork search there would run in the forked child
  of a multithreaded parent — the documented hazard — and its failure would surface as
  a spawn error, not a clean refusal.
- **Why not in the worker thread itself:** `setrlimit` is process-wide. While the
  search tries candidates below the account count, the worker's own soft limit sits
  below the count, and any sibling activity thread forking in that window gets
  `EAGAIN` — cross-activity interference. The helper confines every limit change to
  itself; the worker's limits are never touched.
- **Why a script by file path, not `-m` or an import:** importing the package costs
  about 321 ms (measured) because `quarry_activities/__init__.py` imports
  diff/repo/reporting. The probe module imports only stdlib, so it runs both as an
  imported module (unit tests) and as a script (the helper) without the package cost.
- **The remaining `preexec_fn`** only calls `setrlimit` with precomputed numbers —
  syscalls, the same shape as today's code. The hazardous part (the search) is out of
  the child.
- **Cost:** one helper spawn per Tier-1 run (tens of milliseconds plus the ~3 ms
  search). Tier 1 is wiring/correctness only; acceptable. No caching: the count drifts
  (measured), so every run measures fresh.

### D3. The search: bracket by doubling, bisect; soft-only; bounded in probes and time

The pure function `search_process_count(probe, hard, *, max_probes, budget_s)` takes an
injectable probe (`candidate -> bool`, "a fork at this soft limit succeeds"):

1. **Ascent:** candidates 64, 128, 256, …, clamped at a finite inherited hard. The
   first candidate that admits a fork is the upper bracket; the last that fails is the
   lower.
2. **Bisection** between the brackets finds the smallest admitting soft limit `L*`;
   `count = L* − 1`.
3. **Each probe:** `setrlimit(RLIMIT_NPROC, (candidate, hard))` — soft only, hard never
   touched (lowering hard is irreversible: measured `ValueError`) — then fork; the
   probe child exits immediately; `EAGAIN` means refused. Any other `OSError` aborts
   the search as a measurement failure.

Bounds: `MAX_PROBES = 64` and `SEARCH_BUDGET_SECONDS = 2.0` (measured need: 16 probes,
~3 ms — the bounds are orders of magnitude of headroom). Exhausting either bound is a
measurement failure, reported as such. The helper spawn itself runs under
`PROBE_HELPER_TIMEOUT_SECONDS = 10` in `sandbox.py`; every wait names its timeout.
Helper timeout, nonzero exit, unreadable output, or spawn failure (e.g. `EAGAIN`
because the worker's own soft limit is at or below the account count) each refuse with
the cause named.

**Privileged runs:** the kernel does not enforce `NPROC` for root or
`CAP_SYS_ADMIN`/`CAP_SYS_RESOURCE` (`setrlimit(2)`). Every probe admits, the search
converges to the lower bound (count 0), the limit becomes the allowance alone, and the
kernel ignores it. The requirement states this plainly; no refusal is added (fixed by
the request).

**No-resource platforms:** `run()` skips measurement and limits entirely, as today
(the `AttributeError` path in `_set_rlimits`).

### D4. The two hard-limit cases both refuse, before anything executes

- **Case A — no limit up to the inherited hard admits a fork (hard ≤ count).** At run
  level this surfaces as helper-spawn failure: the worker itself cannot fork, because
  soft ≤ hard ≤ count. Inside the search it is the ascent exhausting at the hard
  ceiling. Both report the same cause class — the count cannot be measured under the
  inherited hard limit. The search-level path is unit-tested with an injected
  never-admitting probe (task 2.4); the run-level path is integration-tested in an
  isolated child (task 2.3).
- **Case B — the count is measurable but count + allowance > inherited hard.** Setting
  soft above hard is refused without privilege; raising hard is impossible
  unprivileged; lowering hard to clamp is irreversible and would silently shrink the
  allowance. Refuse.

Rejected alternatives: clamping the limit to hard (silently changes the containment
contract); running without the limit (the request fixes fail-closed). The refusal
happens after the existing validation steps and before the command spawns; staging
input files is not execution.

### D5. The refusal: `SandboxLimitError`, defined beside `ToolSecurityError`

A new `SandboxLimitError(Exception)` in `src/quarry_activities/sandbox.py`, beside
`ToolSecurityError` (line 68) — where the module's own errors live. (`EgressPolicyError`
lives in `quarry/egress.py` because it is shared across tiers; this refusal is the
local backend's.) Raised by `LocalSubprocessSandbox.run` before the spawn; no
`SandboxResult` is returned. It propagates like the module's other pre-execution
refusals: `sandbox_exec_activity` does not catch backend errors, so the activity fails
loud with the exception class name.

Messages name the cause:

- `process count could not be measured: <detail>` — helper spawn `EAGAIN`, timeout, or
  unreadable output; the detail names which.
- `computed process limit <limit> exceeds the inherited hard limit <hard>` — case B.
- `no process limit up to the inherited hard limit <hard> admits a fork` — the
  search-level exhaustion (case A inside the helper).
- `process limit could not be applied: <error>` — the `NPROC` `setrlimit` fails at
  spawn; a fail-closed backstop (the parent pre-validates, so it should not fire).

Not a subclass of `ToolSecurityError`: a limit that cannot be applied is an environment
capability failure, not a request violating a security boundary; the distinct class
keeps the cause matchable where activity errors surface the class name.

### D6. The margin: 16, named here, used by the cap test

The count drifts between measurement and run (measured spread 14 over ~2 s, 17 over
~13 s; the cap check landed at 63 of 64). The product sets count + allowance exactly
and the kernel enforces it; drift moves the effective allowance. The cap test asserts
the started count within `NPROC_ALLOWANCE ± CAP_DRIFT_MARGIN` with `CAP_DRIFT_MARGIN =
16`, and that the next fork was refused with `EAGAIN`. 16 covers the observed
short-window spread with headroom while keeping the assertion sharp (±25% of the
allowance). The margin is a test tolerance named here, not an operator setting. The
busy fixture (allowance + 1 live sleepers) dominates the count with stable processes,
and the measurement-to-run gap is sub-second.

### D7. Nothing else moves

CPU `(10, 10)` and address space `(512 MB, 512 MB)` keep their values and their
placement in the child, including the existing best-effort handling on platforms
without `resource`. The regression test is a sandboxed command reporting its own
rlimits (task 3.3).

## Risks / Trade-offs

- [Drift shrinks the effective allowance between measurement and run] → the limit
  tracks the count, so a busy account still works; the cap test's margin bounds the
  assertion; refusal fires only when the limit cannot be applied, not on drift alone.
- [The helper spawn adds latency to every Tier-1 run] → tens of milliseconds
  (stdlib-only script); Tier 1 is wiring/correctness only.
- [Probe forks transiently add processes to the account] → each probe child exits
  immediately; ~16 probes in ~3 ms; the found count includes the helper itself, whose
  exit frees one slot (within the margin).
- [A privileged run is not contained by this limit] → stated plainly in the
  requirement; production containment is Tier 2/3 (module docstring); no behavior
  change was asked for.
- [The worker's own soft NPROC below the account count blocks measurement] → refusal
  names the cause; the operator fixes the worker's limits; fail closed rather than run
  uncontained.
- [`setrlimit` remains in `preexec_fn`] → only syscalls with precomputed numbers, the
  existing shape; the search (the hazardous part) runs in the single-threaded helper.

## Migration Plan

No migration: the behavior change is the fix. Land the spec, then the build (red
proofs first), then close through the CLI. Rollback: revert the build commit; the old
`(64, 64)` behavior returns.

## Open Questions

None — every item the request left to the design is settled above with its evidence.
