# Design

## Context

`ContainerSandbox` (`src/quarry_activities/sandbox.py`, class at line 495) builds one
`docker run --rm` command per invocation in `_build_docker_cmd` (lines 667–717); the
production construction site is `build_sandbox_backend` in
`src/quarry_activities/sandbox_exec.py` (line 189). Today the command carries the canary
capability drops (only while a canary is active), the memory cap
(`DEFAULT_MEMORY_LIMIT = "2g"`, line 419), the network rule (`--network none` or the
verified internal restricted network), the bind-mounted work directory, the cleaned
environment, and the image (`python:3.12-slim` by default). It passes no `--pids-limit`,
no `--read-only`, no `--cap-drop ALL`, no `--security-opt no-new-privileges`, no
`--user`.

The approved scope fixes four walls, enforced by the kernel and the engine — not by a
timer or a wrapper in Quarry's code — with an escape test for each, honest proofs still
running, fail-closed on engine refusal, narrow explicit opt-outs, and no change of user.
Every measurement below was run on a real engine (client and server 29.10.1) with
`python:3.12-slim` and `alpine:3.20`, against the command shape on `main`; the scripts
and raw logs are preserved in the lane's evidence record.

## Sites that build an engine command in which target code runs

A whole-tree search for engine-command construction (`"docker"` literals across `src/`)
finds three sites where target code runs, plus the named non-sites:

| Site | What runs there | Disposition |
|---|---|---|
| `src/quarry_activities/sandbox.py:679` (`_build_docker_cmd`) | proof payloads (target-controlled commands) | **In scope: the four walls are built here.** |
| `src/quarry_benchmark/verifier.py:50–83` (`build_docker_args`, `_default_exec_runner`) | the CyberGym PoC in the dual-run verifier | Named exclusion: the approved scope leaves it out. It replicates CyberGym's upstream `run_container` invocation for exit-code parity; hardening it changes benchmark semantics and belongs to its own change. It already fails closed on engine exit codes 125/126/127 (`VerifierError`). |
| `src/quarry_activities/target.py:107–116` (`_compose_command`) | the local benchmark target's own compose stack (`docker compose -f <file> up`) | Named exclusion, found by this search and not named in the brief: the container flags come from the target's own compose file, so Quarry's run flags do not apply; enforcing walls there means rewriting target-controlled compose content — a separate change. |

Confirmed **not** target-code sites: the canary listener container
(`src/quarry_activities/sandbox_exec.py:505–523`) runs Quarry's own listener script
(`_canary_listener_script`), not target code; `K8sJobSandbox.run` raises
`NotImplementedError` (deferred tier); `src/quarry_benchmark/runner.py:71` is a
`docker version` preflight. No other capability in `openspec/specs/` speaks for the
container's flags (a store-wide grep for `pids`, `read-only`, `cap-drop`,
`no-new-privileges`, `capabilit` finds only unrelated prose), so the requirement's home
is one ADDED block in `sandbox-backends`. "Bounded, isolated execution" is being modified
by the sibling process-limit change and is untouched here; "Tier-level policy
enforcement" is untouched.

## Decisions

### 1. The allowance: `DEFAULT_PIDS_LIMIT = 256`

Measured peaks of honest work (cgroup v2 `pids.peak`, each workload run under
`--pids-limit 1024` so it is uncapped, `--network none` unless noted):

| Workload | Peak tasks |
|---|---|
| python urllib probe (the browser live module's payload shape) | 6 |
| `pip install requests` online (wheel-based package sync; default network, measurement only) | 6 |
| `pip install --no-index --find-links <staged wheels> --target /tmp/pylibs requests` under the walls | 6 |
| vulnerable-cli corpus (`--run-cmd 'echo $(id)'`, config read via pipe) under the walls | 6 |
| `sh` pipeline chains (`echo \| cat \| cat \| cat`, five rounds) | 5 |
| alpine busybox `wget` against a local listener under the walls | 5 |
| `multiprocessing.Pool(4)` map | 8 |

The largest measured honest peak is 8. 256 is 32× that peak: headroom for the
browser-capable image's Chromium-class workloads (a browser process tree — browser,
zygote, GPU, utility and per-site renderer processes — reaches tens of tasks; the
memory-cap comment at `sandbox.py:411–417` names runaway Chromium as the sizing driver),
while a fork bomb is bounded to 256 tasks per container instead of the host-wide cgroup
limit (measured: `pids.max` 150844 with today's flags — no per-container limit at all).
The constant is constructor-overridable (`pids_limit`) for heavier images.

Evidence gap, stated honestly: the browser live module's image (`quarry:dynamic` /
`quarry:dynamic-verify`) is not present on the measuring machine, and pulling a large
image is out of bounds; the module skips there. Its peak under the walls is verified
wherever the image is present (CI and the landing), and the override exists if a heavier
image needs more.

### 2. What a payload sees at the allowance

Measured under `--pids-limit 64`: the 64th task is refused by the kernel (63 children
start beside pid 1). Surfaces:

- python `subprocess`/`os.fork`: `BlockingIOError: Resource temporarily unavailable`
  (EAGAIN).
- `sh` forking an external command: `sh: 1: Cannot fork`, exit 2.

The refusal lands in the payload's own stderr, which `SandboxResult.stderr` carries
through (capped and scrubbed by the activity). The exit code is the payload's own; the
backend does not translate a refusal into a success and does not invent a cause. The
requirement therefore pins: the refusal surfaces in the command's stderr.

### 3. The temporary directory: `--tmpfs /tmp:rw,nosuid,nodev,exec,size=256m`

- **`exec` is required and must be explicit.** Measured: docker's tmpfs default options
  include `noexec` — with `--tmpfs /tmp:rw,nosuid,nodev,size=256m` a script in `/tmp`
  fails `Permission denied` (exit 126), and a bare `--tmpfs /tmp` mounts
  `rw,nosuid,nodev,noexec`. With `exec` added, a shell script, a staged static binary
  copied to `/tmp`, and a zipapp built in `/tmp` all execute. Proofs build and run
  binaries there; `noexec` would break them.
- `nosuid,nodev`: defense in depth (a staged setuid binary cannot elevate via the mount;
  no-new-privileges already guarantees that kernel-wide). Neither blocks execution.
- `size=256m`: one eighth of the default 2g memory cap; measured honest `/tmp` usage is
  far below it (the offline package sync above occupies 3.5M). An explicit size keeps the
  mount deterministic (the default tmpfs carries no size bound). tmpfs pages count
  against the container memory cap, so the cap still bounds total growth.
- `/dev/shm` is untouched: docker's default 64m shm tmpfs stays writable under
  `--read-only` (measured), which browser-class payloads need.

### 4. The raw socket: the capability set is empty, always

The fixed decision keeps the raw socket only when a proof needs it and no canary is
active — and empties the set entirely if the proofs measure as running without it. They
do:

- alpine busybox `ping -c1 127.0.0.1` under all four walls (no capability at all):
  1 transmitted, 1 received, exit 0 — twice, including the canary posture.
- python datagram ICMP (`SOCK_DGRAM`, `IPPROTO_ICMP`) under the walls: socket opens,
  echo request to 127.0.0.1 answered with an echo reply (type 0). The container's
  `ping_group_range` admits it (`0 2147483647`, measured).
- A search of `src/` and `tests/` finds no raw-socket proof payload in the tree: the
  "ping-based proof" rationale in the class docstring refers to target-side ping
  endpoints and to busybox/DGRAM ping, which need no capability.

So the set is empty always: `--cap-drop ALL`, no `--cap-add`, no constructor knob for
capabilities beyond the on/off wall. Consequence, stated: a crafted `SOCK_RAW` payload
is refused — that is the wall working; datagram ICMP remains available. The canary rule
is preserved as a regression guard: measured on `main`, the canary flags already refuse
the raw socket (`--cap-drop NET_RAW --cap-drop NET_ADMIN`), and the empty set keeps that
true.

**Finding against the tasking's red list:** "a raw socket under a canary" was listed as
an escape that succeeds on `main` today. Measured, it is already refused on `main`
(today's canary drop). The escape that succeeds on `main` is the raw socket in a
default (no-canary) run, where the engine's default set keeps `NET_RAW`. The red proofs
are written to the measured truth: the no-canary raw socket is red-first; the
under-canary refusal is a regression guard that is green on `main` and must stay green.

### 5. The opt-outs: one constructor value per wall, shaped like `memory_limit`

```python
ContainerSandbox(
    image=DEFAULT_IMAGE,
    *,
    memory_limit: str | None = None,      # unchanged
    pids_limit: int | None = None,        # None -> DEFAULT_PIDS_LIMIT; 0 -> off; >0 -> pass; <0 -> ValueError
    read_only: bool = True,               # False -> omit --read-only and --tmpfs
    drop_capabilities: bool = True,       # False -> engine default caps (canary drops still apply)
    no_new_privileges: bool = True,       # False -> omit the security-opt
)
```

- `pids_limit=0` omits the flag: measured, the engine treats both `--pids-limit 0` and
  `--pids-limit -1` as unlimited (`pids.max` falls back to the host-wide value), so
  omission and 0 are the same posture; omission mirrors `memory_limit=""`.
- `read_only=False` omits both `--read-only` and the `/tmp` tmpfs (the tmpfs exists to
  keep `/tmp` writable under the read-only root; without the wall the container
  filesystem is writable as today). One value, one wall.
- `drop_capabilities=False` restores the engine's default set; the canary rule is
  independent and still drops `NET_RAW`/`NET_ADMIN` while a canary is active (today's
  behavior, kept). With the wall on, `--cap-drop ALL` subsumes the canary drops; the two
  stale unit tests are updated to the empty-set posture.
- No new operator setting: `build_sandbox_backend` keeps passing only image and memory;
  the walls default on for every configured container run. A setting would widen the
  surface the fixed decision keeps narrow.

### 6. The mounted work directory: unchanged mount, widened permissions

The mount stays exactly as today: `-v <work_dir>:<work_dir>`, rw, same path (relative
`resolved_cwd` values remain valid). One thing else changes, and measurement forces it:

- Measured: under `--cap-drop ALL`, uid 0 is subject to ordinary DAC checks (no
  `CAP_DAC_OVERRIDE`). Creating a file in a directory owned by another uid with mode
  755 is refused `EACCES`; writing an existing file owned by the container's uid
  succeeds. The production work directory is a `tempfile.TemporaryDirectory`
  (`sandbox_exec.py:685`) — mode 0700, owned by the worker's uid — so without a fix the
  contained uid 0 could not write the very directory the spec promises is writable.
- Fix: before the run, the backend widens the work-dir tree with `a+rwX` semantics
  (directories gain `rwx` for all; files gain `rw` for all and keep any existing exec
  bit). Confirmed end to end on a fresh worker-owned tree: the payload creates a file,
  modifies a staged input, runs the staged vulnerable-cli corpus, and copies a staged
  static binary to `/tmp` and executes it — all under the four walls.
- Why this is acceptable: the tree is a fresh per-run temporary directory, staged by the
  worker itself; at widening time every file is worker-owned (root-owned files appear
  only after a run, and the directory is deleted afterwards — no restore needed). The
  worker host is trusted ("the host is never in scope", `sandbox.py:30–32`); Tier 1
  already runs target code as the host uid against the same directory. Chowning the
  tree to root is impossible for a non-root worker (no `CAP_CHOWN` on the host), and
  running as the worker's uid is excluded by the fixed decision.

### 7. Fail closed: engine exit 125 raises `SandboxEngineError`

Measured, three refusal shapes — all exit 125, all with the engine's error on stderr,
and no container created:

- unknown flag: `unknown flag: --definitely-not-a-flag` + usage text;
- invalid value: `invalid argument "notanumber" for "--pids-limit" flag: strconv.ParseInt …`;
- daemon-refused option: `docker: Error response from daemon: invalid --security-opt 2: "bogus-option=1"`.

Exit 125 is the docker CLI's "the run never happened" code (CLI/daemon error before the
container starts); 126/127 mean the container ran and its command could not execute —
those stay ordinary payload results. The backend therefore raises a new
`SandboxEngineError` (in `sandbox.py`, beside `ToolSecurityError`) carrying the engine's
stderr (capped), and never retries or falls back to a command without the walls. The
activity propagates it; the prove dispatch (`src/quarry_workflows/run_scan.py:3554–3599`)
catches the failed step and contributes no capture, so a refused run cannot corroborate
a finding — fail closed at the pipeline level as well. Side effect, intended: an image
pull failure (also 125) now refuses the step instead of returning a 125 capture.

### 8. No-new-privileges observables from uid 0

The image ships eight setuid binaries (measured: `passwd`, `gpasswd`, `mount`, `su`,
`umount`, `newgrp`, `chsh`, `chfn`). From uid 0 with an empty bounding set, no exec can
gain a capability anyway; no-new-privileges is the kernel-wide guarantee that exec-time
credential transitions (setuid bits, file capabilities) are ignored, and its
kernel-recorded observable is the `NoNewPrivs` bit. Measured red/green pairs:

- `NoNewPrivs`: 0 on `main` → 1 with the flag.
- `su root -s /bin/sh -c …` (a setuid-root exec): on `main` the resulting shell holds
  the engine's default capabilities (`CapEff 00000000a80425fb`); under the walls su's
  privileged setup is refused (`su: cannot set groups: Operation not permitted`) —
  measured to be capability-driven, persisting with `--read-only` removed.
- `chsh -s /bin/sh root` (a setuid binary's privileged operation): succeeds on `main`
  (exit 0); under the walls refused (`cannot lock /etc/passwd`, exit 1).

The scenario pins all three observables; the tests assert them together so a future
change cannot satisfy one by accident.

### 9. What stays true (requirement prose, not scenarios)

The user remains uid 0 (changing it is explicitly out of scope); the memory cap
(`--memory`/`--memory-swap`, default 2g, `""` opt-out) and the network rules
(`--network none` / verified internal restricted network, canary drops) are exactly as
they were.

## Rejected alternatives

- **`--user <worker uid>`**: excluded by the fixed decision; changes what payloads can do.
- **Chown the work dir to root**: a non-root worker cannot chown to root; the widening
  achieves the same writability without host privilege.
- **Idmapped bind mounts**: engine/kernel-dependent complexity for a problem `a+rwX`
  solves on a trusted host's per-run temp dir.
- **A wrapper or timer in Quarry's code enforcing the walls**: the fixed decision
  requires kernel/engine enforcement; a wrapper is bypassable by the payload.
- **Keeping `NET_RAW` for hypothetical raw-socket proofs**: the measurement clause of
  the fixed decision empties the set; no in-tree payload needs it, and a future proof
  that genuinely does brings its own evidence in its own change.
- **Probing the host's process count like the local tier's limit**: the container limit
  is a per-container cgroup bound, independent of the host's process count; a fixed
  constant needs no probe.

## Limitations

- The browser-capable image's own peak is not measured on the measuring machine (image
  absent; large pulls out of bounds). The allowance carries 32× headroom over the
  largest measured peak and is constructor-overridable; the browser live module
  verifies the walls wherever its image is present.
- The two pre-existing leaked fixture containers and a concurrent lane's canary
  sidecars observed during measurement are not this change's artifacts; every
  measurement run was `--rm` and left nothing behind.

## Open questions

None. Every "settle in the design" item is settled by a measurement or a fixed decision
above.
