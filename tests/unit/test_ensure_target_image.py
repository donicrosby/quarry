"""Tests: ensure-target-image and its place in the scan's start sequence.

The activity's fake container-engine runner pins the inspect/pull decision and
what is recorded as the digest actually used. The stage test pins the order the
workflow relies on — image present before anything timed — and that a failed
pull reaches no finding/result write.
"""

from __future__ import annotations

import inspect
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from quarry.schemas import ResolvedImageTargetSpec
from quarry_activities.image_target import (
    PULL_TIMEOUT_SECONDS,
    TargetImageError,
    build_target_run_command,
    ensure_target_image_impl,
)
from quarry_activities.inputs import EnsureTargetImageResult
from quarry_workflows.image_target_stage import ensure_image_ready, pin_image_reference

_IMAGE = "example/harness:latest"
_IMAGE_ID = "sha256:" + "0" * 64


def _completed(argv: list[str], returncode: int = 0, stdout: str = "", stderr: str = "") -> Any:
    return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr=stderr)


class _Engine:
    """Fake container-engine command runner, keyed by the docker subcommand."""

    def __init__(
        self,
        *,
        inspect_id: tuple[int, str, str] = (0, "sha256:abc123", ""),
        pull: tuple[int, str, str] = (0, "pulled", ""),
        inspect_full: tuple[int, str, str] | None = None,
        raises_inspect: BaseException | None = None,
        raises_pull: BaseException | None = None,
    ) -> None:
        self.inspect_id = inspect_id
        self.pull = pull
        self.inspect_full = inspect_full or (
            0,
            json.dumps(
                [
                    {
                        "Id": "sha256:abc123",
                        "RepoDigests": [f"{_IMAGE.split(':')[0]}@sha256:def456"],
                    }
                ]
            ),
            "",
        )
        self.raises_inspect = raises_inspect
        self.raises_pull = raises_pull
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> Any:
        self.calls.append((list(argv), dict(kwargs)))
        if argv[1:2] == ["pull"] and self.raises_pull is not None:
            raise self.raises_pull
        if argv[1:2] == ["image"] and self.raises_inspect is not None:
            raise self.raises_inspect
        if argv[1:3] == ["image", "inspect"] and "--format" in argv:
            return _completed(argv, *self.inspect_id)
        if argv[1:2] == ["pull"]:
            return _completed(argv, *self.pull)
        if argv[1:3] == ["image", "inspect"]:
            return _completed(argv, *self.inspect_full)
        raise AssertionError(f"unexpected command {argv}")

    def subcommands(self) -> list[list[str]]:
        return [argv[1:2] for argv, _ in self.calls]


def test_a_present_image_is_confirmed_without_a_pull() -> None:
    engine = _Engine()
    result = ensure_target_image_impl(_IMAGE, run_command=engine)

    assert isinstance(result, EnsureTargetImageResult)
    assert result.image == _IMAGE
    assert result.image_id == "sha256:abc123"
    assert result.repo_digest == f"{_IMAGE.split(':')[0]}@sha256:def456"
    assert result.pulled is False
    assert ["pull"] not in engine.subcommands()


def test_a_missing_image_is_pulled_first() -> None:
    engine = _Engine(inspect_id=(1, "", "Error: No such image"))
    result = ensure_target_image_impl(_IMAGE, run_command=engine)

    assert result.pulled is True
    assert ["pull"] in engine.subcommands()
    pull_call = next(call for call in engine.calls if call[0][1:2] == ["pull"])
    assert pull_call[1]["timeout"] == PULL_TIMEOUT_SECONDS


def test_a_failed_pull_refuses_the_image_by_name() -> None:
    engine = _Engine(inspect_id=(1, "", "Error"), pull=(1, "", "manifest unknown: x"))
    with pytest.raises(TargetImageError, match="could not be pulled: manifest unknown"):
        ensure_target_image_impl(_IMAGE, run_command=engine)


def test_a_pull_timeout_names_the_wait() -> None:
    engine = _Engine(
        inspect_id=(1, "", "Error"),
        raises_pull=subprocess.TimeoutExpired(cmd="docker pull", timeout=PULL_TIMEOUT_SECONDS),
    )
    with pytest.raises(TargetImageError, match=f"{PULL_TIMEOUT_SECONDS}s"):
        ensure_target_image_impl(_IMAGE, run_command=engine)


def test_an_unreachable_engine_is_an_infrastructure_error_not_absence() -> None:
    engine = _Engine(raises_inspect=FileNotFoundError("docker"))
    with pytest.raises(TargetImageError, match="container engine is unavailable"):
        ensure_target_image_impl(_IMAGE, run_command=engine)


def test_a_repo_digest_absent_from_inspect_is_recorded_as_none() -> None:
    engine = _Engine(
        inspect_full=(0, json.dumps([{"Id": "sha256:abc123", "RepoDigests": None}]), ""),
    )
    assert ensure_target_image_impl(_IMAGE, run_command=engine).repo_digest is None


def test_a_blank_image_is_refused() -> None:
    with pytest.raises(TargetImageError, match="non-empty image reference"):
        ensure_target_image_impl("   ")


def test_a_flag_shaped_image_is_refused_before_the_engine_is_called() -> None:
    engine = _Engine()
    with pytest.raises(TargetImageError, match="image reference"):
        ensure_target_image_impl("--privileged", run_command=engine)
    assert engine.calls == []


# ---------------------------------------------------------------------------
# The run executes the bytes presence resolved, never the mutable tag
# ---------------------------------------------------------------------------


def _resolved(**overrides: Any) -> ResolvedImageTargetSpec:
    values: dict[str, Any] = {
        "image": _IMAGE,
        "command": ["/harness/run", "{input}"],
        "time_limit_seconds": 10,
        "memory_limit": "2g",
        "output_limit_bytes": 1024,
    }
    values.update(overrides)
    return ResolvedImageTargetSpec.model_validate(values)


def test_a_run_names_the_image_id_presence_resolved() -> None:
    spec = _resolved()
    pinned = pin_image_reference(spec, image_id=_IMAGE_ID)

    assert pinned.image == _IMAGE_ID
    # Every other field is carried through unchanged.
    assert pinned.command == spec.command
    assert pinned.time_limit_seconds == spec.time_limit_seconds
    assert pinned.memory_limit == spec.memory_limit
    assert pinned.output_limit_bytes == spec.output_limit_bytes


def test_an_empty_image_id_refuses_rather_than_running_the_tag() -> None:
    with pytest.raises(ValueError, match="image id"):
        pin_image_reference(_resolved(), image_id="   ")


def test_the_run_vector_refuses_to_pull_and_names_the_pinned_image(tmp_path: Path) -> None:
    pinned = pin_image_reference(_resolved(), image_id=_IMAGE_ID)
    command = build_target_run_command(
        pinned,
        input_path=tmp_path / "input",
        container_name="c",
        network=None,
    )

    assert command[command.index("--pull") + 1] == "never"
    assert command[-2] == _IMAGE_ID  # the image positional, before the one argv tail


def test_the_workflow_pins_the_round_to_the_image_it_ensured() -> None:
    """A regression that drops the pin (or the ensure result) fails here."""
    from quarry_workflows.run_scan import RunScanWorkflow

    round_source = inspect.getsource(
        RunScanWorkflow._run_round  # type: ignore[reportPrivateUsage]
    )
    assert "pin_image_reference(" in round_source
    assert "image_id=image_run_reference" in round_source
    run_source = inspect.getsource(
        RunScanWorkflow._run  # type: ignore[reportPrivateUsage]
    )
    assert "image_run_reference = presence.image_id" in run_source


# ---------------------------------------------------------------------------
# Stage ordering: present before anything timed, and a failure records nothing
# ---------------------------------------------------------------------------


def _fake_stage_calls(*, fail: bool) -> tuple[list[tuple[str, str]], Any, Any, Any]:
    calls: list[tuple[str, str]] = []

    async def execute(activity_name: str, arg: Any = None, **kwargs: Any) -> Any:
        calls.append(("activity", activity_name))
        if fail:
            raise TargetImageError(f"image target '{_IMAGE}' could not be pulled: nope")
        return EnsureTargetImageResult(image=_IMAGE, image_id="sha256:abc123", pulled=True)

    async def persist(operation: str, payload: dict[str, Any]) -> None:
        calls.append(("persist", operation))

    async def event(event_type: str, payload: dict[str, str]) -> None:
        calls.append(("event", event_type))

    return calls, execute, persist, event


async def test_the_image_is_made_present_before_the_first_timed_step() -> None:
    calls, execute, persist, event = _fake_stage_calls(fail=False)
    await ensure_image_ready(
        image=_IMAGE,
        scan_id="scan-1",
        execute_activity=execute,
        persist_state=persist,
        append_event=event,
    )
    calls.append(("model", "hunt"))  # the first timed step, in the caller

    assert calls[0] == ("activity", "ensure-target-image")
    assert ("persist", "update_scan_metadata") in calls
    assert calls.index(("persist", "update_scan_metadata")) < calls.index(("model", "hunt"))
    assert ("event", "target.image_ready") in calls
    assert calls.index(("event", "target.image_ready")) < calls.index(("model", "hunt"))
    assert not any(op in {"save_final_finding", "save_candidate_finding"} for _, op in calls)


async def test_a_failed_pull_stops_before_any_state_or_result_is_written() -> None:
    calls, execute, persist, event = _fake_stage_calls(fail=True)
    with pytest.raises(TargetImageError, match="could not be pulled"):
        await ensure_image_ready(
            image=_IMAGE,
            scan_id="scan-1",
            execute_activity=execute,
            persist_state=persist,
            append_event=event,
        )
    assert calls == [("activity", "ensure-target-image")]
