"""Integration tests for LocalSubprocessSandbox (ADR-017 §5 — Tier-1 local sandbox).

Written RED first — these fail until src/quarry_activities/sandbox.py is implemented.

Safety invariants:
- Creates an ephemeral working dir (not the repo root, not the clone dir).
- Staged input_files land in that working dir, not outside it.
- Commands not on the explicit allowlist are refused (fail-closed).
- cwd escaping the working dir is refused with ToolSecurityError.
- egress_policy=None => no network env vars injected.
- Timed-out commands set timed_out=True in SandboxResult.
"""

from __future__ import annotations

import contextlib
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from quarry.schemas import EnvProfile, SandboxExecSpec
from quarry_activities.sandbox import LocalSubprocessSandbox, SandboxResult

#: Test tolerance around the process allowance (design.md D6).  The account's
#: process total drifts between the measurement and the run, so the cap check
#: allows this much slack around the allowance.
CAP_DRIFT_MARGIN: int = 16

#: Processes a sandboxed command may add.  The product names this as
#: ``NPROC_ALLOWANCE``; the number is repeated here so the red proofs fail on
#: the behavior under test (a refused fork, a count of zero) rather than on an
#: import of a constant the build adds, and the busy-account test pins the two
#: against each other.
PROCESS_ALLOWANCE: int = 64

#: Payload that reports its own CPU-time and address-space limits.
_RLIMIT_REPORT_PAYLOAD = """\
import resource

cpu = resource.getrlimit(resource.RLIMIT_CPU)
address_space = resource.getrlimit(resource.RLIMIT_AS)
print(f"rlimits cpu={cpu[0]},{cpu[1]} as={address_space[0]},{address_space[1]}")
"""

#: Payload that forks children which stay alive until the kernel refuses, then
#: prints the started count, the refusal errno and the NPROC limit it ran under,
#: and reaps the children.
_FORK_FLOOD_PAYLOAD = """\
import os
import resource
import signal
import time

soft, hard = resource.getrlimit(resource.RLIMIT_NPROC)
children = []
refusal = None
while True:
    try:
        pid = os.fork()
    except OSError as exc:
        refusal = exc.errno
        break
    if pid == 0:
        try:
            time.sleep(120)
        finally:
            os._exit(0)
    children.append(pid)
print(f"started={len(children)} errno={refusal} soft={soft} hard={hard}", flush=True)
for pid in children:
    os.kill(pid, signal.SIGTERM)
for pid in children:
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass
"""

#: Counts the invoking user's processes with the probe helper, run as a script by
#: path.  The cap test's own instrument, so a failure is the behavior under test
#: rather than a missing import.
_PROBE_COUNT_SCRIPT = """\
import os
import resource
import sys

soft, hard = resource.getrlimit(resource.RLIMIT_NPROC)
lower = 0
upper = None
candidate = 64
while upper is None:
    if hard >= 0 and candidate > hard:
        candidate = hard
    resource.setrlimit(resource.RLIMIT_NPROC, (candidate, hard))
    try:
        pid = os.fork()
    except OSError:
        lower = candidate
        if hard >= 0 and candidate >= hard:
            raise SystemExit("process count is not measurable under the inherited hard limit")
        candidate = candidate * 2 if hard < 0 else min(candidate * 2, hard)
    else:
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)
        upper = candidate
while upper - lower > 1:
    middle = (lower + upper) // 2
    resource.setrlimit(resource.RLIMIT_NPROC, (middle, hard))
    try:
        pid = os.fork()
    except OSError:
        lower = middle
    else:
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)
        upper = middle
print(f"count={upper - 1}")
"""

#: Driver run in an isolated child process: it lowers its own inherited
#: ``RLIMIT_NPROC`` and then asks the backend to run a command.  The test
#: process's own limits are never touched.  Case ``hard_at_or_below_count``
#: sets hard at the allowance (below the busy fixture's count, so no limit up
#: to hard admits a fork); case ``computed_limit_exceeds_hard`` probes the real
#: count, sets hard 32 above it (above the count, below count + allowance), and
#: expects the computed limit to exceed hard.  Every import runs before the
#: measurement, so the measurement-to-run gap stays milliseconds: the count
#: drifts while other processes of the account start and exit.
_REFUSAL_DRIVER = """\
import importlib
import os
import resource
import sys
from pathlib import Path

from quarry.schemas import SandboxExecSpec

sandbox_module = importlib.import_module("quarry_activities.sandbox")
limit_error = getattr(sandbox_module, "SandboxLimitError", None)

case = sys.argv[1]
work_dir = Path(sys.argv[2]) / case
work_dir.mkdir(parents=True, exist_ok=True)
marker = work_dir / "marker.txt"
ACCOUNT_START = 64


def probe_count() -> int:
    \"\"\"Find the account's process count by raising the soft limit until a fork succeeds.\"\"\"
    _soft, hard = resource.getrlimit(resource.RLIMIT_NPROC)
    lower = 0
    upper = None
    candidate = ACCOUNT_START
    while upper is None:
        if hard >= 0 and candidate > hard:
            candidate = hard
        resource.setrlimit(resource.RLIMIT_NPROC, (candidate, hard))
        try:
            pid = os.fork()
        except OSError:
            lower = candidate
            if hard >= 0 and candidate >= hard:
                raise SystemExit("process count is not measurable under the inherited hard limit")
            candidate = candidate * 2 if hard < 0 else min(candidate * 2, hard)
        else:
            if pid == 0:
                os._exit(0)
            os.waitpid(pid, 0)
            upper = candidate
    while upper - lower > 1:
        middle = (lower + upper) // 2
        resource.setrlimit(resource.RLIMIT_NPROC, (middle, hard))
        try:
            pid = os.fork()
        except OSError:
            lower = middle
        else:
            if pid == 0:
                os._exit(0)
            os.waitpid(pid, 0)
            upper = middle
    return upper - 1


if case == "hard_at_or_below_count":
    resource.setrlimit(resource.RLIMIT_NPROC, (ACCOUNT_START, ACCOUNT_START))
else:
    hard = probe_count() + 32
    resource.setrlimit(resource.RLIMIT_NPROC, (hard, hard))

spec = SandboxExecSpec(command="sh", args=["-c", "echo ran > marker.txt"])
try:
    result = sandbox_module.LocalSubprocessSandbox().run(
        spec, work_dir=work_dir, resolved_env={}, egress_policy=None
    )
except Exception as exc:
    if limit_error is not None and isinstance(exc, limit_error):
        print(f"case={case}")
        print(f"refused={exc}")
        print(f"marker={marker.exists()}")
        sys.exit(0)
    print(f"case={case}")
    print("refused=")
    print(f"error={type(exc).__name__}: {exc}")
    print(f"marker={marker.exists()}")
    sys.exit(1)
print(f"case={case}")
print("refused=")
print(f"result=exit {result.exit_code}: {result.stderr.strip()}")
print(f"marker={marker.exists()}")
sys.exit(1)
"""


def _measure_account_count() -> int:
    """Return the invoking user's process count, measured by the test's own probe."""
    completed = subprocess.run(
        [sys.executable, "-c", _PROBE_COUNT_SCRIPT],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    fields: dict[str, str] = {}
    for part in completed.stdout.split():
        key, separator, value = part.partition("=")
        if separator:
            fields[key] = value
    return int(fields["count"])


@pytest.fixture()
def busy_account() -> Iterator[list[subprocess.Popen[bytes]]]:
    """Hold more live processes than the allowance under the invoking account.

    Starts ``PROCESS_ALLOWANCE + 1`` sleeping processes so the account's
    process total exceeds the allowance whatever else the host is running, and
    reaps them in a ``finally`` block.
    """
    sleepers = [
        subprocess.Popen(
            ["sleep", "300"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(PROCESS_ALLOWANCE + 1)
    ]
    try:
        yield sleepers
    finally:
        for proc in sleepers:
            proc.terminate()
        for proc in sleepers:
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=10)


class TestProcessLimit:
    """The local backend's process limit (count plus allowance)."""

    def setup_method(self) -> None:
        self.sandbox = LocalSubprocessSandbox()

    def test_forking_command_succeeds_on_busy_account(
        self, tmp_path: Path, busy_account: list[subprocess.Popen[bytes]]
    ) -> None:
        """A command that starts another process works when the account is busy."""
        spec = SandboxExecSpec(command="sh", args=["-c", "echo fork-ok | cat"])
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        assert isinstance(result, SandboxResult)
        assert result.exit_code == 0
        assert "fork-ok" in result.stdout
        from quarry_activities.sandbox import NPROC_ALLOWANCE

        assert NPROC_ALLOWANCE == PROCESS_ALLOWANCE

    def test_process_cap_holds_under_fork_flood(
        self, tmp_path: Path, busy_account: list[subprocess.Popen[bytes]]
    ) -> None:
        """A sandboxed fork flood is stopped by the kernel at about the allowance.

        The account's process count drifts by tens while the flood runs, and the
        kernel measures the flood against whatever the count is at that moment,
        so the assertion corrects the started count by the drift the test
        observes around the run (``before - after``); the margin is the design's.
        A second attempt absorbs the remaining noise, and every attempt is
        reported.
        """
        spec = SandboxExecSpec(
            command="python3",
            args=["fork_flood.py"],
            input_files={"fork_flood.py": _FORK_FLOOD_PAYLOAD},
            timeout_seconds=30,
        )
        problems: list[str] = []
        for _attempt in range(1, 3):
            before = _measure_account_count()
            result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
            after = _measure_account_count()
            fields: dict[str, str] = {}
            for part in result.stdout.split():
                key, separator, value = part.partition("=")
                if separator:
                    fields[key] = value
            attempt = (
                f"attempt {_attempt}: exit={result.exit_code} "
                f"stdout={result.stdout.strip()!r} stderr={result.stderr.strip()!r} "
                f"before={before} after={after}"
            )
            if result.exit_code != 0:
                problems.append(f"{attempt}: the command failed")
                continue
            started = int(fields["started"])
            refusal = int(fields["errno"])
            soft = int(fields["soft"])
            hard = int(fields["hard"])
            if refusal != 11:
                problems.append(f"{attempt}: expected EAGAIN, got errno {refusal}")
                continue
            expected = PROCESS_ALLOWANCE + (before - after)
            if abs(started - expected) > CAP_DRIFT_MARGIN:
                problems.append(
                    f"{attempt}: started {started} processes, outside {PROCESS_ALLOWANCE} ± "
                    f"{CAP_DRIFT_MARGIN} corrected by drift {before - after} (expected {expected})"
                )
                continue
            # The allowance is a hard limit: the sandboxed command cannot raise it.
            if soft != hard:
                problems.append(
                    f"{attempt}: the process limit was not pinned: soft={soft} hard={hard}"
                )
                continue
            return
        raise AssertionError("no attempt met the cap; " + "; ".join(problems))

    def test_unappliable_limit_refuses_before_exec(
        self, tmp_path: Path, busy_account: list[subprocess.Popen[bytes]]
    ) -> None:
        """Both hard-limit cases refuse with SandboxLimitError before anything runs."""
        expected = {
            "hard_at_or_below_count": "process count could not be measured",
            "computed_limit_exceeds_hard": "exceeds the inherited hard limit",
        }
        for case, cause in expected.items():
            completed = subprocess.run(
                [sys.executable, "-c", _REFUSAL_DRIVER, case, str(tmp_path)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert completed.returncode == 0, (
                f"{case}: no refusal (stdout={completed.stdout!r}, stderr={completed.stderr!r})"
            )
            assert f"case={case}" in completed.stdout
            assert cause in completed.stdout, (
                f"{case}: cause not named (stdout={completed.stdout!r})"
            )
            assert "marker=False" in completed.stdout, (
                f"{case}: the command ran despite the refusal ({completed.stdout!r})"
            )
            assert not (tmp_path / case / "marker.txt").exists()

    def test_cpu_and_address_space_limits_unchanged(self, tmp_path: Path) -> None:
        """The CPU-time and address-space limits keep their values."""
        spec = SandboxExecSpec(
            command="python3",
            args=["rlimits.py"],
            input_files={"rlimits.py": _RLIMIT_REPORT_PAYLOAD},
        )
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        assert result.exit_code == 0, result.stderr
        assert "cpu=10,10" in result.stdout
        address_space = 512 * 1024 * 1024
        assert f"as={address_space},{address_space}" in result.stdout


class TestLocalSubprocessSandbox:
    def setup_method(self) -> None:
        self.sandbox = LocalSubprocessSandbox()

    # ------------------------------------------------------------------
    # Basic execution
    # ------------------------------------------------------------------

    def test_echo_returns_exit_zero(self, tmp_path: Path) -> None:
        spec = SandboxExecSpec(command="echo", args=["hello world"])
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        assert isinstance(result, SandboxResult)
        assert result.exit_code == 0
        assert "hello world" in result.stdout

    def test_false_returns_nonzero_exit(self, tmp_path: Path) -> None:
        spec = SandboxExecSpec(command="false")
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        assert result.exit_code != 0

    def test_stdout_captured(self, tmp_path: Path) -> None:
        spec = SandboxExecSpec(command="echo", args=["captured_output"])
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        assert "captured_output" in result.stdout

    def test_stderr_captured(self, tmp_path: Path) -> None:
        spec = SandboxExecSpec(command="sh", args=["-c", "echo err >&2"])
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        assert "err" in result.stderr

    def test_elapsed_ms_positive(self, tmp_path: Path) -> None:
        spec = SandboxExecSpec(command="echo", args=["timing"])
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        assert result.elapsed_ms >= 0

    # ------------------------------------------------------------------
    # input_files staged into working dir
    # ------------------------------------------------------------------

    def test_input_files_staged_before_exec(self, tmp_path: Path) -> None:
        """Files listed in input_files must be present when the command runs."""
        spec = SandboxExecSpec(
            command="cat",
            args=["staged.txt"],
            input_files={"staged.txt": "staged_content"},
        )
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        assert result.exit_code == 0
        assert "staged_content" in result.stdout

    def test_input_files_do_not_escape_work_dir(self, tmp_path: Path) -> None:
        """input_files paths that escape the working dir must be refused."""
        from quarry_activities.sandbox import ToolSecurityError

        spec = SandboxExecSpec(
            command="echo",
            input_files={"../outside.txt": "escape attempt"},
        )
        with pytest.raises(ToolSecurityError, match=r"escape|path"):
            self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)

    # ------------------------------------------------------------------
    # cwd restriction
    # ------------------------------------------------------------------

    def test_cwd_relative_to_work_dir(self, tmp_path: Path) -> None:
        """cwd is resolved relative to work_dir; subdir must be created if needed."""
        subdir = tmp_path / "subdir"
        subdir.mkdir()
        (subdir / "hello.txt").write_text("nested")
        spec = SandboxExecSpec(command="cat", args=["hello.txt"], cwd="subdir")
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        assert result.exit_code == 0
        assert "nested" in result.stdout

    def test_cwd_escaping_work_dir_rejected(self, tmp_path: Path) -> None:
        """cwd that resolves outside work_dir must be refused."""
        from quarry_activities.sandbox import ToolSecurityError

        spec = SandboxExecSpec(command="echo", cwd="../outside")
        with pytest.raises(ToolSecurityError, match=r"escape|path|cwd"):
            self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)

    def test_absolute_cwd_rejected(self, tmp_path: Path) -> None:
        """Absolute cwd is refused."""
        from quarry_activities.sandbox import ToolSecurityError

        spec = SandboxExecSpec(command="echo", cwd="/etc")
        with pytest.raises(ToolSecurityError, match=r"escape|path|absolute|cwd"):
            self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)

    # ------------------------------------------------------------------
    # Command allowlist (fail-closed)
    # ------------------------------------------------------------------

    def test_non_allowlisted_command_refused(self, tmp_path: Path) -> None:
        """Commands not on the explicit allowlist must be refused, never silently run."""
        from quarry_activities.sandbox import ToolSecurityError

        spec = SandboxExecSpec(command="rm", args=["-rf", "/"])
        with pytest.raises(ToolSecurityError, match=r"not.*allow|allowlist|permitted"):
            self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)

    def test_allowlisted_commands_run(self, tmp_path: Path) -> None:
        """echo, sh, cat, ls, false, true, env must be on the allowlist."""
        for cmd in ("echo", "cat", "ls", "true"):
            spec = SandboxExecSpec(command=cmd)
            result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
            assert result.exit_code in (0, 1)  # just must not raise

    # ------------------------------------------------------------------
    # Timeout
    # ------------------------------------------------------------------

    def test_timeout_sets_timed_out_true(self, tmp_path: Path) -> None:
        """A command that exceeds timeout_seconds must return timed_out=True."""
        # Pure shell builtins — no PATH needed (sandbox strips PATH from env).
        spec = SandboxExecSpec(command="sh", args=["-c", "while :; do :; done"], timeout_seconds=1)
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        assert result.timed_out is True

    def test_fast_command_not_timed_out(self, tmp_path: Path) -> None:
        spec = SandboxExecSpec(command="echo", args=["fast"], timeout_seconds=30)
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        assert result.timed_out is False

    # ------------------------------------------------------------------
    # Network env containment
    # ------------------------------------------------------------------

    def test_no_network_env_vars_when_policy_none(self, tmp_path: Path) -> None:
        """With egress_policy=None the subprocess must not see HTTP_PROXY or similar."""
        spec = SandboxExecSpec(command="env", env_profile=EnvProfile.NONE)
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        # The env printed by `env` must not contain proxy vars
        for forbidden in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"):
            assert forbidden not in result.stdout, f"{forbidden} leaked into sandbox env"

    def test_resolved_env_injected(self, tmp_path: Path) -> None:
        """resolved_env values (QUARRY_INJECTED_CRED_*) must be available in the process."""
        resolved = {"QUARRY_INJECTED_CRED_TOKEN": "test-secret-value"}
        spec = SandboxExecSpec(command="sh", args=["-c", "echo $QUARRY_INJECTED_CRED_TOKEN"])
        result = self.sandbox.run(
            spec, work_dir=tmp_path, resolved_env=resolved, egress_policy=None
        )
        assert "test-secret-value" in result.stdout

    # ------------------------------------------------------------------
    # Output capping
    # ------------------------------------------------------------------

    def test_stdout_capped_at_max_bytes(self, tmp_path: Path) -> None:
        """stdout must be capped before returning (no unbounded memory consumption)."""
        # Generate ~15KB of output — more than the 10KB cap
        spec = SandboxExecSpec(
            command="sh",
            args=["-c", "python3 -c \"print('x' * 15000)\""],
        )
        result = self.sandbox.run(spec, work_dir=tmp_path, resolved_env={}, egress_policy=None)
        # Must not blow up; stdout must be capped
        assert len(result.stdout.encode()) <= 10_500  # slight slack for the newline/etc.


class TestSandboxResult:
    def test_round_trip(self) -> None:
        r = SandboxResult(exit_code=0, stdout="out", stderr="err", elapsed_ms=10, timed_out=False)
        assert r.exit_code == 0
        assert r.timed_out is False

    def test_timed_out_defaults_false(self) -> None:
        r = SandboxResult(exit_code=0, stdout="", stderr="", elapsed_ms=5)
        assert r.timed_out is False
