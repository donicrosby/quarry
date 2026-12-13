# Tasks

## 1. Spec and evidence (landed with the spec commit)

- [x] 1.1 Author the change through the pinned CLI (`openspec new change
  sandbox-process-limit`; each artifact at the path its `instructions` returns).
  Proof: `validate sandbox-process-limit --strict` prints the change valid, with no
  `✗` and no `would refuse`.
- [x] 1.2 Confirm the home: "Bounded, isolated execution" is the only requirement
  speaking for the local backend's limits, and `proof-and-sandbox-execution` holds
  environment rules, not limits. Proof: design.md §Context cites the spec lines and
  the grep result; the delta modifies exactly that requirement.
- [x] 1.3 Reproduce the measurements: fork under 64 refused; the soft-only probe
  search finds the count (16 probes, milliseconds); count + 64 admits about 64 live
  children then `EAGAIN`; raising a lowered hard limit fails (`ValueError`); the
  drift spread; the eight busy-account integration failures on main. Proof:
  design.md §Measured evidence records the figures and methods; the review re-runs
  the probe and the failing tests.
- [x] 1.4 Prove the fold in one scratch copy outside the worktree (clock pinned to
  UTC): archive with the pinned CLI, then `validate --specs --strict` clean; the
  modified requirement appears exactly once in `sandbox-backends`, its time and
  network scenarios kept word for word, nothing else changed. Proof: the fold
  rehearsal logged in the evidence bundle; the review repeats it.
- [x] 1.5 Gate and publication scan: `bash scripts/openspec-validate.sh` prints
  `openspec: OK`; the range scan against `origin/main` is clean; the diff holds only
  the change directory; every commit carries the repository identity. Proof: gate
  and scan output in the evidence bundle.

## 2. Red proofs (build; each proof is its own task; red on main first)

- [x] 2.1 Busy-account red test: add
  `TestProcessLimit::test_forking_command_succeeds_on_busy_account` to
  `tests/integration/test_local_sandbox.py`. A fixture starts `NPROC_ALLOWANCE + 1`
  live sleeper processes under the invoking account (cleaned up in finally); the
  sandboxed command `sh -c "echo fork-ok | cat"` must return exit 0 with `fork-ok` on
  stdout. Red on main: `exit_code=2`, stderr `Cannot fork` (design.md §Measured
  evidence). Proof: the pytest run red on main, green after 3.3.
- [x] 2.2 Cap red test: add `TestProcessLimit::test_process_cap_holds_under_fork_flood`
  to the same file, same busy fixture. A sandboxed `python3` payload forks children
  that stay alive until the kernel refuses, prints the started count and the refusal
  errno, then waits for the children. Assert the count within
  `NPROC_ALLOWANCE ± CAP_DRIFT_MARGIN` (16, design.md D6) and refusal errno `EAGAIN`.
  Red on main: the first fork is refused, count 0. Proof: pytest red on main, green
  after 3.3.
- [x] 2.3 Refusal red tests: add
  `TestProcessLimit::test_unappliable_limit_refuses_before_exec` to the same file,
  covering both hard-limit cases in isolated child processes (the test process's own
  limits are never lowered): (A) hard at or below the account count — the measurement
  cannot run; (B) hard above the count but below count + allowance — the computed
  limit exceeds hard. Each case asserts `SandboxLimitError` raised with the cause
  named, no `SandboxResult` returned, and a command-written marker file absent
  (nothing ran). Red on main: no refusal exists — an ordinary failed `SandboxResult`
  is returned. Proof: pytest red on main, green after 3.2.
- [x] 2.4 Search unit red tests: add `tests/unit/test_sandbox_process_limit.py`
  exercising `search_process_count` with an injected probe: a fake count is recovered
  exactly; the probe budget and the time budget bound the search; a never-admitting
  probe reports the hard-limit cause; probes touch only the soft limit. Red on main:
  the module does not exist (ImportError). Proof: pytest red on main, green after 3.1.

## 3. Implementation (build)

- [ ] 3.1 Add `src/quarry_activities/nproc_probe.py` (stdlib only):
  `search_process_count(probe, hard, *, max_probes, budget_s)` pure with an injectable
  probe; the real fork probe touches soft only; bracket by doubling, then bisect;
  `MAX_PROBES = 64`, `SEARCH_BUDGET_SECONDS = 2.0`; a script entry (`main()`) printing
  the count or the refusal cause. Proof: the 2.4 unit tests green.
- [ ] 3.2 Add `SandboxLimitError` beside `ToolSecurityError` in
  `src/quarry_activities/sandbox.py`; `LocalSubprocessSandbox.run` measures via the
  helper script (`PROBE_HELPER_TIMEOUT_SECONDS = 10`), computes
  `count + NPROC_ALLOWANCE`, and refuses before the spawn on every unappliable cause,
  with the messages in design.md D5. Proof: the 2.3 refusal tests green.
- [ ] 3.3 Name the allowance `NPROC_ALLOWANCE = 64` in `sandbox.py`; the child's
  preexec applies the computed NPROC plus unchanged CPU (10 s) and address-space
  (512 MB) limits; the no-resource-module path skips measurement and limits as today.
  Add `TestProcessLimit::test_cpu_and_address_space_limits_unchanged` (a sandboxed
  command reports its own rlimits). Proof: 2.1 and 2.2 green; the CPU/AS regression
  test green.
- [ ] 3.4 Whole-suite verification: `tests/unit`, `tests/golden`, `tests/integration`
  all pass, including the eight busy-account failures named in design.md; the
  CI-equivalent battery (lock check, ruff, format check, pyright, vulture; prompt lint
  if prompts are touched). Proof: full-suite and gate output.

## 4. Landing

- [ ] 4.1 Run the full gate battery on the assembled tree. Proof: gate output.
- [ ] 4.2 Close through the CLI: `validate sandbox-process-limit --strict`, then
  `archive sandbox-process-limit --yes`; the store gate prints `openspec: OK` after.
  Proof: the archive line and the gate output.
