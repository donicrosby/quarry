"""Tests: one input run against an image target, control by control.

The fake container-engine runner captures the exact ``docker run`` invocation,
so each test asserts the confinement it pins: fixed vector with an entrypoint
override, read-only input mount, no pull, network posture, memory/time/output
bounds, and the infrastructure-code carve-out. No daemon is touched.

The bounded-stream tests at the end exercise the production process runner
with a real child: the mechanism, not only the stored size, is what they pin —
a flooding target must never be materialized whole in harness memory.
"""

from __future__ import annotations

import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

import pytest

from quarry.schemas import (
    ArtifactKind,
    DestinationSet,
    EgressPolicy,
    ResolvedImageTargetSpec,
    TargetInputCapture,
)
from quarry_activities import image_target as image_target_module
from quarry_activities.image_target import (
    INFRASTRUCTURE_EXIT_CODES,
    BoundedRunResult,
    build_target_run_command,
    run_bounded_process,
    run_target_input_impl,
)
from quarry_activities.inputs import TargetInputRunInput
from quarry_artifacts.local import LocalArtifactStore
from quarry_models.redaction import Scrubber

_IMAGE = "example/harness:latest"
_INPUT_BYTES = b"\x00\x01candidate-bytes\xff"


def _spec(
    *,
    time_limit_seconds: int = 10,
    memory_limit: str = "2g",
    output_limit_bytes: int = 10 * 1024,
    network_enabled: bool = False,
) -> ResolvedImageTargetSpec:
    return ResolvedImageTargetSpec(
        image=_IMAGE,
        command=["/harness/run", "--file", "{input}", "--flag"],
        time_limit_seconds=time_limit_seconds,
        memory_limit=memory_limit,
        output_limit_bytes=output_limit_bytes,
        network_enabled=network_enabled,
    )


class _RunEngine:
    def __init__(
        self,
        *,
        returncode: int = 0,
        stdout: bytes = b"clean run",
        stderr: bytes = b"",
        timed_out: bool = False,
        stdout_truncated: bool = False,
        stderr_truncated: bool = False,
        raises: BaseException | None = None,
    ) -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out
        self.stdout_truncated = stdout_truncated
        self.stderr_truncated = stderr_truncated
        self.raises = raises
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    def __call__(
        self,
        argv: list[str],
        *,
        timeout_seconds: int,
        output_limit_bytes: int,
    ) -> BoundedRunResult:
        self.calls.append(
            (
                list(argv),
                {
                    "timeout_seconds": timeout_seconds,
                    "output_limit_bytes": output_limit_bytes,
                },
            )
        )
        if self.raises is not None:
            raise self.raises
        return BoundedRunResult(
            exit_code=self.returncode,
            stdout=self.stdout,
            stderr=self.stderr,
            stdout_truncated=self.stdout_truncated,
            stderr_truncated=self.stderr_truncated,
            timed_out=self.timed_out,
        )

    @property
    def argv(self) -> list[str]:
        return self.calls[0][0]


def _prepare(tmp_path: Path, spec: ResolvedImageTargetSpec) -> tuple[TargetInputRunInput, str]:
    artifact_root = str(tmp_path / "artifacts")
    store = LocalArtifactStore(artifact_root)
    ref = store.put_bytes(
        "input-1",
        _INPUT_BYTES,
        kind=ArtifactKind.TARGET_INPUT,
        content_type="application/octet-stream",
    )
    inp = TargetInputRunInput(
        scan_id="scan-1",
        candidate_finding_id="cf-1",
        run_index=0,
        image_target_json=spec.model_dump_json(),
        input_artifact_json=ref.model_dump_json(),
        artifact_store_path=artifact_root,
        staging_root=str(tmp_path / "staging"),
    )
    return inp, artifact_root


def test_a_confined_run_carries_every_control(tmp_path: Path) -> None:
    spec = _spec()
    inp, artifact_root = _prepare(tmp_path, spec)
    engine = _RunEngine()

    capture = run_target_input_impl(inp, run_process=engine)

    argv = engine.argv
    assert isinstance(capture, TargetInputCapture)
    # Fixed vector, entrypoint overridden, no shell wrapper.
    assert argv[:2] == ["docker", "run"]
    assert argv[argv.index("--entrypoint") + 1] == "/harness/run"
    staged_input = tmp_path / "staging" / "scan-1" / "cf-1" / "0" / "input"
    assert argv[-3:] == ["--file", str(staged_input), "--flag"]
    assert str(staged_input) in argv
    assert "sh" not in argv and "-c" not in argv
    # Read-only input mount at the placeholder path.
    mount = argv[argv.index("-v") + 1]
    assert mount == f"{staged_input}:{staged_input}:ro"
    # No network absent an opt-in, and the memory/time bounds are applied.
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("--memory") + 1] == "2g"
    assert argv[argv.index("--memory-swap") + 1] == "2g"
    # The image is never pulled at run time: a missing image is an
    # infrastructure failure, not a silent, unrecorded transfer.
    assert argv[argv.index("--pull") + 1] == "never"
    assert argv[-4] == _IMAGE
    # The stream bound and the time limit reach the process runner.
    assert engine.calls[0][1]["timeout_seconds"] == 10
    assert engine.calls[0][1]["output_limit_bytes"] == 10 * 1024
    # The staged input is exactly the stored bytes.
    assert staged_input.read_bytes() == _INPUT_BYTES
    # Streams are stored quarantined, scrubbed and wrapped.
    assert len(capture.artifact_refs) == 2
    store = LocalArtifactStore(artifact_root)
    stdout_ref, stderr_ref = capture.artifact_refs
    assert store.get_bytes(stdout_ref).decode() == "<target_content>clean run</target_content>"
    assert store.get_bytes(stderr_ref).decode() == "<target_content></target_content>"
    assert stdout_ref.metadata.get("quarantined") is True
    assert capture.classification == "clean"
    assert capture.infrastructure_failure is False


def test_a_time_limit_kills_the_container_and_records_the_expiry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = _spec(time_limit_seconds=3)
    inp, _ = _prepare(tmp_path, spec)
    engine = _RunEngine(returncode=124, timed_out=True, stdout=b"partial")
    killed: list[str] = []
    monkeypatch.setattr(image_target_module, "_kill_container", killed.append)

    capture = run_target_input_impl(inp, run_process=engine)

    assert capture.timed_out is True
    assert capture.exit_code == 124
    assert capture.classification == "limited"
    assert killed and killed[0].startswith("quarry-target-")


def test_a_container_engine_infrastructure_code_is_never_a_verdict(tmp_path: Path) -> None:
    spec = _spec()
    inp, _ = _prepare(tmp_path, spec)
    engine = _RunEngine(returncode=125, stderr=b"docker: daemon error")

    capture = run_target_input_impl(inp, run_process=engine)

    assert capture.infrastructure_failure is True
    assert capture.classification == ""
    assert capture.reason == "infrastructure-exit:125"
    assert 125 in INFRASTRUCTURE_EXIT_CODES


def test_an_unreachable_engine_is_not_an_outcome(tmp_path: Path) -> None:
    spec = _spec()
    inp, _ = _prepare(tmp_path, spec)
    engine = _RunEngine(raises=FileNotFoundError("docker"))

    with pytest.raises(FileNotFoundError):
        run_target_input_impl(inp, run_process=engine)


def test_output_over_the_bound_is_truncated_and_recorded(tmp_path: Path) -> None:
    spec = _spec(output_limit_bytes=64)
    inp, artifact_root = _prepare(tmp_path, spec)
    engine = _RunEngine(stdout=b"A" * 10_000)

    capture = run_target_input_impl(inp, run_process=engine)

    assert capture.truncated is True
    stored = LocalArtifactStore(artifact_root).get_bytes(capture.artifact_refs[0]).decode()
    inner = stored.removeprefix("<target_content>").removesuffix("</target_content>")
    assert len(inner.encode()) == 64


def test_network_opt_in_attaches_only_the_resolved_destination_set_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = _spec(network_enabled=True)
    inp, _ = _prepare(tmp_path, spec)
    policy = EgressPolicy(
        destination_sets=[DestinationSet(name="target-host", allowed_ips=["127.0.0.1"])]
    )
    inp = inp.model_copy(update={"egress_policy_json": policy.model_dump_json()})
    ensured: list[str] = []

    def _record_network(name: str) -> None:
        ensured.append(name)

    monkeypatch.setattr(image_target_module, "ensure_restricted_network", _record_network)
    engine = _RunEngine()

    run_target_input_impl(inp, run_process=engine)

    network = engine.argv[engine.argv.index("--network") + 1]
    assert network.startswith("quarry-egress-")
    assert ensured == [network]


def test_an_empty_policy_permits_no_egress_even_with_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = _spec(network_enabled=True)
    inp, _ = _prepare(tmp_path, spec)
    inp = inp.model_copy(update={"egress_policy_json": EgressPolicy().model_dump_json()})

    def _refuse_network(name: str) -> None:
        pytest.fail(f"no network may be created for an empty policy (got {name})")

    monkeypatch.setattr(image_target_module, "ensure_restricted_network", _refuse_network)
    engine = _RunEngine()

    run_target_input_impl(inp, run_process=engine)

    assert engine.argv[engine.argv.index("--network") + 1] == "none"


def test_a_registered_secret_in_output_is_scrubbed_before_storage(tmp_path: Path) -> None:
    spec = _spec()
    inp, artifact_root = _prepare(tmp_path, spec)
    scrubber = Scrubber()
    scrubber.register_secret("SUPER-SECRET-VALUE")
    engine = _RunEngine(stdout=b"token=SUPER-SECRET-VALUE", stderr=b"")

    capture = run_target_input_impl(inp, run_process=engine, scrubber=scrubber)

    assert capture.scrubber_hits >= 1
    stored = LocalArtifactStore(artifact_root).get_bytes(capture.artifact_refs[0]).decode()
    assert "SUPER-SECRET-VALUE" not in stored
    assert "[REDACTED_SECRET_1]" in stored


def test_the_placeholder_is_replaced_only_by_the_staged_path(tmp_path: Path) -> None:
    spec = _spec()
    staged = tmp_path / "in" / "candidate"
    command = build_target_run_command(spec, input_path=staged, container_name="c", network=None)
    assert "{input}" not in " ".join(command)
    assert command[command.index("--entrypoint") + 1] == "/harness/run"
    assert "--file" in command
    assert str(staged) in command


# ---------------------------------------------------------------------------
# The buffered path is bounded: a flooding target cannot exhaust harness memory
# ---------------------------------------------------------------------------


def test_the_buffered_path_is_bounded_to_the_cap_not_the_stream_size() -> None:
    """128 MiB crosses the pipes; the harness must hold only the cap.

    The assertion is on peak traced memory, not on the stored size: it fails
    for any implementation that reads the streams whole before truncating.
    """
    script = (
        "import sys\n"
        "chunk = b'A' * 65536\n"
        "for _ in range(1024):\n"
        "    sys.stdout.buffer.write(chunk)\n"
        "    sys.stderr.buffer.write(chunk)\n"
    )
    tracemalloc.start()
    try:
        result = run_bounded_process(
            [sys.executable, "-c", script],
            timeout_seconds=120,
            output_limit_bytes=4096,
        )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert result.exit_code == 0
    assert result.stdout == b"A" * 4096
    assert result.stderr == b"A" * 4096
    assert result.stdout_truncated is True
    assert result.stderr_truncated is True
    assert peak < 16 * 1024 * 1024, f"harness peak memory grew to {peak} bytes"


def test_the_time_limit_returns_partial_output_and_kills_the_child() -> None:
    script = "import sys, time\nsys.stdout.write('partial')\nsys.stdout.flush()\ntime.sleep(30)\n"
    started = time.monotonic()
    result = run_bounded_process(
        [sys.executable, "-c", script],
        timeout_seconds=1,
        output_limit_bytes=1024,
    )
    elapsed = time.monotonic() - started

    assert elapsed < 20
    assert result.timed_out is True
    assert result.exit_code == 124
    assert result.stdout == b"partial"
