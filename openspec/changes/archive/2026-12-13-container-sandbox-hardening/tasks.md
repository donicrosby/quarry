# Tasks

## 1. Spec and evidence (the authoring change)

- [x] 1.1 Repeat the brief's search: every site that builds an engine command in which target code runs is accounted — proof: the design's Sites table (three target-code sites with dispositions, plus the confirmed non-sites), from a whole-tree grep of engine-command construction in `src/`.
- [x] 1.2 Measure on the real engine (29.10.1, `python:3.12-slim`, `alpine:3.20`): main's escapes, each wall alone and together, honest-workload peaks, refusal surfaces, tmpfs exec behavior, ping without the raw socket, setuid observables, engine flag refusal, and the work-dir DAC condition — proof: the measurement scripts and raw logs preserved in the lane's evidence record; every number cited in the design comes from them.
- [x] 1.3 Author proposal, design, spec delta and tasks through the pinned CLI; `validate container-sandbox-hardening --strict` clean; `bash scripts/openspec-validate.sh` prints `openspec: OK`; the fold proven in a scratch copy (the new requirement appears exactly once in `sandbox-backends`, nothing else changes) — proof: the validation and fold outputs recorded with the lane's evidence.

## 2. Build the walls

- [x] 2.1 Add `DEFAULT_PIDS_LIMIT = 256`, the tmpfs option constant (`rw,nosuid,nodev,exec,size=256m`), and the constructor values `pids_limit`, `read_only`, `drop_capabilities`, `no_new_privileges` with validation (a negative `pids_limit` is refused) — proof: new unit tests in `tests/unit/test_container_sandbox.py` pin the default argv (all four walls present) and each opt-out (only its own wall absent), mirroring the memory-cap test class.
- [x] 2.2 `_build_docker_cmd` emits the walls; the canary drops still apply when `drop_capabilities=False`; `run` widens the work-dir tree `a+rwX` before the docker command — proof: the argv unit tests plus the live work-dir test (4.4); the widening is asserted on a worker-owned `tmp_path`.
- [x] 2.3 Add `SandboxEngineError`; `run` raises it on engine exit 125 carrying the engine's stderr, with no fallback and no second attempt — proof: a mocked-125 unit test (raises with the engine text, exactly one subprocess call) and the live injected-flag test (3.7).
- [x] 2.4 Replace the two stale unit tests (`test_canary_active_drops_net_raw_and_net_admin`, `test_no_canary_keeps_raw_sockets`) with empty-set assertions (canary run: `--cap-drop ALL`; default run: no capability added) — proof: the named tests pass and the old raw-socket rationale is gone from the file.

## 3. Red proofs — each its own task, each run on a real engine

All live in `tests/integration/test_container_containment_live.py` (new module, skipped
where no engine answers, the house idiom of the three live modules). "Red on main" is
the measured state today; each test fails against `main`'s command and passes once the
walls are built.

- [x] 3.1 Process cap: `test_default_run_refuses_fork_past_allowance` — the payload forks 300 sleeping children and reports the count and first refusal; red on main: "started 300 of 300, never refused" (no per-container limit; measured 200 of 200 start); green: the kernel refuses the start beyond the allowance and the refusal (EAGAIN) is in stderr.
- [x] 3.2 Read-only root: `test_default_run_refuses_write_inside_container_fs` — the payload writes a file at the container root; red on main: the write succeeds; green: refused `Read-only file system`, while work-dir and `/tmp` writes succeed.
- [x] 3.3 Raw socket without a canary: `test_default_run_refuses_raw_socket` — the payload opens `SOCK_RAW`/`IPPROTO_ICMP`; red on main: allowed (the default set keeps `NET_RAW`); green: refused `Operation not permitted`.
- [x] 3.4 `chown`: `test_default_run_refuses_chown_to_another_user` — the payload chowns a work-dir file to another uid; red on main: allowed; green: refused `Operation not permitted`.
- [x] 3.5 `setuid`: `test_default_run_refuses_setuid` — the payload calls `os.setuid` to another uid; red on main: allowed; green: refused `Operation not permitted`.
- [x] 3.6 Setuid binary: `test_setuid_binary_gains_no_privilege` — the payload reads `NoNewPrivs` and execs a setuid-root binary (`su`); red on main: `NoNewPrivs` 0 and the exec'd shell holds the engine's default capabilities; green: `NoNewPrivs` 1, the effective set empty, the binary's privileged operations refused.
- [x] 3.7 Fail closed: `test_engine_refusal_fails_the_run` — an unknown flag injected into the built command against the real engine; red on main: `run()` returns a 125 result; green: `SandboxEngineError` naming the engine's error, exactly one engine invocation, no container left behind.
- [x] 3.8 Canary regression guard: `test_canary_run_refuses_raw_socket` — already green on main (today's canary drop refuses it, measured); must stay green under the empty set. Not red-first: the tasking's red list named this escape inaccurately, and the design records the finding.

## 4. Honest proofs stay green under the walls

- [x] 4.1 The three live modules pass under the default walls: `test_egress_policy_live.py` and `test_canary_proof_live.py` run where the engine answers; `test_browser_worker_containment_live.py` runs where its image is present and skips otherwise (the skip and its reason recorded) — proof: the module runs and their counts, on the build tip.
- [x] 4.2 Build-and-run in the temporary directory: `test_binary_built_in_tmp_runs` — a static binary compiled at test setup is staged, the payload copies it to `/tmp`, chmods and executes it; a zipapp is built in `/tmp` and run — proof: both outputs asserted (measured shape: `hello-from-tmp`, `zipapp-ok`).
- [x] 4.3 Ping without the raw socket: `test_ping_proof_runs_with_empty_caps` — alpine busybox ping and a python datagram ICMP echo under the default walls — proof: the echo reply asserted (measured: exit 0 / reply type 0).
- [x] 4.4 Work-dir writable under the walls: `test_workdir_writable_under_walls` — on a worker-owned `tmp_path`, the payload creates a file and modifies a staged input — proof: both succeed (measured after the `a+rwX` widening; without it, creation is refused `EACCES`).

## 5. Gates and landing

- [x] 5.1 Whole suites on the build tip: `tests/unit` + `tests/golden` (four workers) and `tests/integration` serial — proof: the counts recorded; the eight known `Cannot fork` environment failures named if present, any other failure is the build's.
- [x] 5.2 CI battery: `uv lock --check`, `ruff check .`, `ruff format --check .`, `pyright`, vulture with the allowlist — proof: each green on the build tip.
- [x] 5.3 Store gate: `validate container-sandbox-hardening --strict` and `bash scripts/openspec-validate.sh` (`openspec: OK`); tick as you land — proof: the output lines, boxes ticked in the landing commits.
- [ ] 5.4 Landing (orchestrator): archive through the pinned CLI, pull request, CI green, merge — proof: the pull request URL and merge SHA.
  Left open on purpose: the archive is made by the landing's own commit, and the pull request and the merge SHA this box asks for exist only after this file is frozen. They are recorded in the pull request and the landing report instead.
