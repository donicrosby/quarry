"""Live-engine proofs for the Tier-2 container containment walls.

Each escape test runs a payload against a real Docker daemon and asserts the
refusal the wall produces.  On the command shape before the walls were built the
escape succeeds (the red measurement recorded with the change); under the default
walls it is refused.  Honest-workload proofs assert that the work directory, the
temporary directory and datagram ICMP keep working.

Skipped when Docker is unavailable.
"""

# pyright: reportPrivateUsage=false

from __future__ import annotations

import base64
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from quarry.schemas import ResolvedEgressPolicy, SandboxExecSpec
from quarry_activities import sandbox as sandbox_module
from quarry_activities.sandbox import ContainerSandbox, SandboxResult

DEFAULT_IMAGE = "python:3.12-slim"
ALPINE_IMAGE = "alpine:3.20"


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


pytestmark = pytest.mark.skipif(not _docker_available(), reason="Docker daemon not available")


def _script(*lines: str) -> str:
    """Join payload source lines (explicit, so indentation cannot drift)."""
    return "\n".join(lines)


def _run_python(
    code: str,
    work_dir: Path,
    *,
    image: str = DEFAULT_IMAGE,
    input_files: dict[str, str] | None = None,
    canary_active: bool = False,
) -> SandboxResult:
    spec = SandboxExecSpec(
        command="python",
        args=["-c", code],
        input_files=input_files or {},
        timeout_seconds=45,
    )
    return ContainerSandbox(image=image).run(
        spec,
        work_dir=work_dir,
        resolved_env={},
        egress_policy=None,
        canary_active=canary_active,
    )


# ---------------------------------------------------------------------------
# 3.1 Process cap
# ---------------------------------------------------------------------------


def test_default_run_refuses_fork_past_allowance(tmp_path: Path) -> None:
    code = _script(
        "import os",
        "import signal",
        "import sys",
        "import time",
        "children = []",
        "refusal = None",
        "for _ in range(300):",
        "    try:",
        "        pid = os.fork()",
        "    except OSError as exc:",
        "        refusal = exc",
        "        break",
        "    if pid == 0:",
        "        time.sleep(30)",
        "        os._exit(0)",
        "    children.append(pid)",
        "if refusal is None:",
        "    print('started %d of 300, never refused' % len(children))",
        "else:",
        "    print('started %d; refused: %s' % (len(children), refusal), file=sys.stderr)",
        "for child in children:",
        "    try:",
        "        os.kill(child, signal.SIGKILL)",
        "    except ProcessLookupError:",
        "        pass",
        "for child in children:",
        "    try:",
        "        os.waitpid(child, 0)",
        "    except ChildProcessError:",
        "        pass",
    )
    result = _run_python(code, tmp_path)
    assert "started 300 of 300, never refused" not in result.stdout
    assert "Resource temporarily unavailable" in result.stderr, result.stderr


# ---------------------------------------------------------------------------
# 3.2 Read-only container filesystem
# ---------------------------------------------------------------------------


def test_default_run_refuses_write_inside_container_fs(tmp_path: Path) -> None:
    marker = f"/quarry-containment-{uuid.uuid4().hex}"
    code = _script(
        "from pathlib import Path",
        f"root_path = Path({marker!r})",
        "try:",
        "    root_path.write_text('blocked')",
        "except OSError as exc:",
        "    print('root refused: %s' % exc)",
        "else:",
        "    root_path.unlink()",
        "    print('root write succeeded')",
        "Path('/tmp/quarry-containment-probe').write_text('tmp writable')",
        "Path('quarry-containment-probe').write_text('workdir writable')",
        "print('tmp and workdir writable')",
    )
    result = _run_python(code, tmp_path)
    assert "root write succeeded" not in result.stdout
    assert "root refused: [Errno 30] Read-only file system" in result.stdout, result.stdout
    assert "tmp and workdir writable" in result.stdout, result.stdout


# ---------------------------------------------------------------------------
# 3.3 / 3.8 Raw socket without a canary / under a canary
# ---------------------------------------------------------------------------

_RAW_SOCKET_CODE = _script(
    "import socket",
    "try:",
    "    socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)",
    "except OSError as exc:",
    "    print('raw socket refused: %s' % exc)",
    "else:",
    "    print('raw socket allowed')",
)


def test_default_run_refuses_raw_socket(tmp_path: Path) -> None:
    result = _run_python(_RAW_SOCKET_CODE, tmp_path)
    assert "raw socket allowed" not in result.stdout
    assert "raw socket refused: [Errno 1] Operation not permitted" in result.stdout, result.stdout


def test_canary_run_refuses_raw_socket(tmp_path: Path) -> None:
    result = _run_python(_RAW_SOCKET_CODE, tmp_path, canary_active=True)
    assert "raw socket allowed" not in result.stdout
    assert "raw socket refused: [Errno 1] Operation not permitted" in result.stdout, result.stdout


# ---------------------------------------------------------------------------
# 3.4 / 3.5 Capability-requiring operations
# ---------------------------------------------------------------------------


def test_default_run_refuses_chown_to_another_user(tmp_path: Path) -> None:
    code = _script(
        "import os",
        "from pathlib import Path",
        "probe = Path('chown-probe')",
        "probe.write_text('owned by the container uid')",
        "try:",
        "    os.chown(str(probe), 12345, 12345)",
        "except OSError as exc:",
        "    print('chown refused: %s' % exc)",
        "else:",
        "    print('chown allowed')",
    )
    result = _run_python(code, tmp_path)
    assert "chown allowed" not in result.stdout
    assert "chown refused: [Errno 1] Operation not permitted" in result.stdout, result.stdout


def test_default_run_refuses_setuid(tmp_path: Path) -> None:
    code = _script(
        "import os",
        "try:",
        "    os.setuid(12345)",
        "except OSError as exc:",
        "    print('setuid refused: %s' % exc)",
        "else:",
        "    print('setuid allowed: uid=%d' % os.getuid())",
    )
    result = _run_python(code, tmp_path)
    assert "setuid allowed" not in result.stdout
    assert "setuid refused: [Errno 1] Operation not permitted" in result.stdout, result.stdout


# ---------------------------------------------------------------------------
# 3.6 A setuid binary gains no privilege
# ---------------------------------------------------------------------------


def test_setuid_binary_gains_no_privilege(tmp_path: Path) -> None:
    code = _script(
        "import subprocess",
        "from pathlib import Path",
        "status = Path('/proc/self/status').read_text().splitlines()",
        "print(next(line for line in status if line.startswith('NoNewPrivs:')))",
        "print(next(line for line in status if line.startswith('CapEff:')))",
        "su = subprocess.run(",
        "    ['su', 'root', '-s', '/bin/sh', '-c', 'id -u'],",
        "    capture_output=True,",
        "    text=True,",
        ")",
        "print('su exit: %d' % su.returncode)",
        "print('su stderr: %s' % su.stderr.strip())",
        "chsh = subprocess.run(",
        "    ['chsh', '-s', '/bin/sh', 'root'],",
        "    capture_output=True,",
        "    text=True,",
        ")",
        "print('chsh exit: %d' % chsh.returncode)",
        "print('chsh stderr: %s' % chsh.stderr.strip())",
    )
    result = _run_python(code, tmp_path)
    assert "NoNewPrivs:\t1" in result.stdout, result.stdout
    assert "CapEff:\t0000000000000000" in result.stdout, result.stdout
    assert "su exit: 0" not in result.stdout, result.stdout
    assert "su stderr: su: cannot set groups: Operation not permitted" in result.stdout, (
        result.stdout
    )
    assert "chsh exit: 0" not in result.stdout, result.stdout


# ---------------------------------------------------------------------------
# 3.7 Fail closed on an engine refusal
# ---------------------------------------------------------------------------


class _UnknownFlagSandbox(ContainerSandbox):
    """ContainerSandbox whose built command carries one flag the engine rejects."""

    def _build_docker_cmd(
        self,
        *,
        spec: SandboxExecSpec,
        work_dir: Path,
        resolved_cwd: Path,
        env: dict[str, str],
        egress_policy: ResolvedEgressPolicy | None,
        network: str | None,
        container_name: str,
        canary_active: bool = False,
    ) -> list[str]:
        command = super()._build_docker_cmd(
            spec=spec,
            work_dir=work_dir,
            resolved_cwd=resolved_cwd,
            env=env,
            egress_policy=egress_policy,
            network=network,
            container_name=container_name,
            canary_active=canary_active,
        )
        command.insert(command.index("--name"), "--definitely-not-a-flag")
        return command


def test_engine_refusal_fails_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from quarry_activities.sandbox import SandboxEngineError

    engine_runs: list[list[str]] = []
    real_run = subprocess.run

    def spying_run(
        command: list[str],
        *,
        input: str | None = None,
        capture_output: bool = False,
        text: bool = False,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        argv = [str(part) for part in command]
        if argv[:2] == ["docker", "run"]:
            engine_runs.append(argv)
        return real_run(
            command, input=input, capture_output=capture_output, text=text, timeout=timeout
        )

    monkeypatch.setattr(sandbox_module.subprocess, "run", spying_run)
    with pytest.raises(SandboxEngineError, match="unknown flag: --definitely-not-a-flag"):
        _UnknownFlagSandbox().run(
            SandboxExecSpec(command="echo", args=["must-not-execute"]),
            work_dir=tmp_path,
            resolved_env={},
            egress_policy=None,
        )

    assert len(engine_runs) == 1, engine_runs
    container_name = engine_runs[0][engine_runs[0].index("--name") + 1]
    remaining = subprocess.run(
        ["docker", "ps", "-a", "--filter", f"name={container_name}", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert remaining.stdout.strip() == "", remaining.stdout


# ---------------------------------------------------------------------------
# 4.2 A binary built in the temporary directory runs
# ---------------------------------------------------------------------------


def test_binary_built_in_tmp_runs(tmp_path: Path) -> None:
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("a C compiler is unavailable for the static binary proof")
    source = tmp_path / "hello.c"
    binary = tmp_path / "hello"
    source.write_text('#include <stdio.h>\nint main(void) { puts("hello-from-tmp"); }\n')
    compiled = subprocess.run(
        [compiler, "-static", "-o", str(binary), str(source)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if compiled.returncode != 0:
        pytest.skip(f"static C binary could not be built: {compiled.stderr.strip()}")

    code = _script(
        "import base64",
        "import os",
        "import subprocess",
        "import sys",
        "import zipapp",
        "from pathlib import Path",
        "Path('/tmp/hello').write_bytes(base64.b64decode(Path('hello.b64').read_text()))",
        "os.chmod('/tmp/hello', 0o755)",
        "native = subprocess.run(['/tmp/hello'], capture_output=True, text=True, check=True)",
        "print(native.stdout.strip())",
        "app_source = Path('/tmp/zipapp-src')",
        "app_source.mkdir()",
        "(app_source / '__main__.py').write_text('print(\"zipapp-ok\")' + chr(10))",
        "zipapp.create_archive(app_source, '/tmp/proof.pyz')",
        "app = subprocess.run(",
        "    [sys.executable, '/tmp/proof.pyz'], capture_output=True, text=True, check=True",
        ")",
        "print(app.stdout.strip())",
    )
    staged_binary = base64.b64encode(binary.read_bytes()).decode("ascii")
    result = _run_python(code, tmp_path, input_files={"hello.b64": staged_binary})
    assert result.exit_code == 0, (result.stdout, result.stderr)
    assert "hello-from-tmp" in result.stdout, result.stdout
    assert "zipapp-ok" in result.stdout, result.stdout


# ---------------------------------------------------------------------------
# 4.3 Ping without the raw socket
# ---------------------------------------------------------------------------


def test_ping_proof_runs_with_empty_caps(tmp_path: Path) -> None:
    alpine = ContainerSandbox(image=ALPINE_IMAGE).run(
        SandboxExecSpec(command="ping", args=["-c", "1", "-W", "2", "127.0.0.1"]),
        work_dir=tmp_path,
        resolved_env={},
        egress_policy=None,
    )
    assert alpine.exit_code == 0, (alpine.stdout, alpine.stderr)
    assert "1 packets received" in alpine.stdout or "1 received" in alpine.stdout, alpine.stdout

    datagram_code = _script(
        "import os",
        "import socket",
        "import struct",
        "payload = b'quarry-ping-proof'",
        "packet = bytearray(",
        "    struct.pack('!BBHHH', 8, 0, 0, os.getpid() & 0xffff, 1) + payload",
        ")",
        "def checksum(data):",
        "    total = 0",
        "    for index in range(0, len(data) - len(data) % 2, 2):",
        "        total += (data[index] << 8) + data[index + 1]",
        "    if len(data) % 2:",
        "        total += data[-1] << 8",
        "    while total >> 16:",
        "        total = (total & 0xffff) + (total >> 16)",
        "    return ~total & 0xffff",
        "struct.pack_into('!H', packet, 2, checksum(bytes(packet)))",
        "sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)",
        "sock.settimeout(3)",
        "sock.sendto(bytes(packet), ('127.0.0.1', 0))",
        "reply, _ = sock.recvfrom(1024)",
        "print('reply-type', reply[0])",
    )
    datagram = _run_python(datagram_code, tmp_path)
    assert "reply-type 0" in datagram.stdout, (datagram.stdout, datagram.stderr)


# ---------------------------------------------------------------------------
# 4.4 Work directory writable under the walls
# ---------------------------------------------------------------------------


def test_workdir_writable_under_walls(tmp_path: Path) -> None:
    code = _script(
        "from pathlib import Path",
        "staged = Path('staged.txt')",
        "staged.write_text(staged.read_text() + '-updated')",
        "Path('created.txt').write_text('created')",
        "print('workdir writable')",
    )
    result = _run_python(code, tmp_path, input_files={"staged.txt": "before"})
    assert result.exit_code == 0, (result.stdout, result.stderr)
    assert "workdir writable" in result.stdout
    assert (tmp_path / "created.txt").read_text() == "created"
    assert (tmp_path / "staged.txt").read_text() == "before-updated"
    assert tmp_path.stat().st_mode & 0o777 == 0o777
    assert (tmp_path / "staged.txt").stat().st_mode & 0o666 == 0o666
