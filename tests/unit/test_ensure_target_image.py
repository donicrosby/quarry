"""Tests: ensure-target-image and its place in the scan's start sequence.

The activity's fake container-engine runner pins the inspect/pull decision and
what is recorded as the digest actually used. The stage test pins the order the
workflow relies on — image present before anything timed — and that a failed
pull reaches no finding/result write.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any

import pytest

from quarry_activities.image_target import (
    PULL_TIMEOUT_SECONDS,
    TargetImageError,
    ensure_target_image_impl,
)
from quarry_activities.inputs import EnsureTargetImageResult
from quarry_workflows.image_target_stage import ensure_image_ready

_IMAGE = "example/harness:latest"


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
