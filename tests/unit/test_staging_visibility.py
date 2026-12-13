"""Tests: the staging-visibility probe (image-target change).

The probe is how the product stops assuming the container daemon can see the
host paths a scan writes: a marker is staged under the root and a fixed,
network-less, read-only, timed probe container reads it back. These tests drive
the probe with a fake container-engine runner and assert the exact invocation.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from quarry_activities.image_target import (
    STAGING_PROBE_ARGV,
    STAGING_PROBE_CONTAINER_PATH,
    StagingVisibilityError,
    build_staging_probe_command,
    check_staging_visibility_impl,
)


def _marker_from_argv(argv: list[str]) -> Path:
    mount = argv[argv.index("-v") + 1]
    host_part = mount.split(":", 1)[0]
    return Path(host_part)


class _ProbeEngine:
    def __init__(self, *, read_marker: bool = True, returncode: int = 0) -> None:
        self.read_marker = read_marker
        self.returncode = returncode
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> Any:
        self.calls.append((list(argv), dict(kwargs)))
        if not self.read_marker:
            return subprocess.CompletedProcess(
                argv, self.returncode, stdout="", stderr="cat: no such file"
            )
        marker = _marker_from_argv(argv)
        return subprocess.CompletedProcess(
            argv, self.returncode, stdout=marker.read_text(encoding="utf-8"), stderr=""
        )


def test_a_visible_root_lets_the_first_run_proceed(tmp_path: Path) -> None:
    engine = _ProbeEngine()
    check_staging_visibility_impl(
        staging_root=str(tmp_path / "staging"),
        probe_image="probe:latest",
        run_command=engine,
    )
    assert len(engine.calls) == 1


def test_an_invisible_root_is_refused_naming_the_requirement(tmp_path: Path) -> None:
    engine = _ProbeEngine(read_marker=False, returncode=1)
    with pytest.raises(StagingVisibilityError) as excinfo:
        check_staging_visibility_impl(
            staging_root=str(tmp_path / "staging"),
            probe_image="probe:latest",
            run_command=engine,
        )
    message = str(excinfo.value)
    assert "Run inputs are staged where the daemon can read them" in message
    assert "No input will run" in message


def test_a_probe_that_cannot_run_is_refused_the_same_way(tmp_path: Path) -> None:
    def explode(argv: list[str], **kwargs: Any) -> Any:
        raise FileNotFoundError("docker")

    with pytest.raises(StagingVisibilityError, match="visibility probe could not run"):
        check_staging_visibility_impl(
            staging_root=str(tmp_path / "staging"),
            probe_image="probe:latest",
            run_command=explode,
        )


def test_the_probe_is_confined_and_bounded(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    command = build_staging_probe_command(
        probe_image="probe:latest",
        marker_path=marker,
        container_name="probe-1",
    )

    assert command[0] == "docker"
    assert command[1] == "run"
    assert command[-len(STAGING_PROBE_ARGV) :] == list(STAGING_PROBE_ARGV)
    assert STAGING_PROBE_ARGV == ("cat", STAGING_PROBE_CONTAINER_PATH)
    assert command[command.index("--network") + 1] == "none"
    assert command[command.index("--memory") + 1] == "256m"
    mount = command[command.index("-v") + 1]
    assert mount == f"{marker}:{STAGING_PROBE_CONTAINER_PATH}:ro"
    assert "probe:latest" in command
    assert not any(part == "sh" or part.endswith("/sh") for part in command)


def test_the_probe_carries_a_timeout(tmp_path: Path) -> None:
    engine = _ProbeEngine()
    check_staging_visibility_impl(
        staging_root=str(tmp_path / "staging"),
        probe_image="probe:latest",
        timeout_seconds=7,
        run_command=engine,
    )
    _, kwargs = engine.calls[0]
    assert kwargs["timeout"] == 7
