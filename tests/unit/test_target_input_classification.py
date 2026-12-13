"""Tests: image-target run classification through the shared crash oracle.

The crash-input-proof standard reuses ``fuzz.classify_result``: sanitizer output
wins regardless of exit code, sandbox-boundary signals are limits (not evidence),
a positive exit is clean, and container-engine infrastructure codes are never a
classification at all.
"""

from __future__ import annotations

import pytest

from quarry_activities.image_target import classify_target_run


@pytest.mark.parametrize("exit_code", [-11, 139])
def test_a_signal_death_that_is_not_a_boundary_signal_is_a_crash(exit_code: int) -> None:
    result = classify_target_run(exit_code=exit_code, stdout="", stderr="", timed_out=False)
    assert result.classification == "crashed"
    assert result.signal == "SIGSEGV"
    assert result.infrastructure_failure is False


def test_sanitizer_output_is_a_crash_regardless_of_exit_code() -> None:
    result = classify_target_run(
        exit_code=0,
        stdout="",
        stderr="==1==ERROR: AddressSanitizer: heap-buffer-overflow",
        timed_out=False,
    )
    assert result.classification == "crashed"
    assert result.sanitizer == "asan"


def test_sanitizer_output_outranks_a_timeout() -> None:
    result = classify_target_run(
        exit_code=124,
        stdout="",
        stderr="runtime error: signed integer overflow",
        timed_out=True,
    )
    assert result.classification == "crashed"
    assert result.sanitizer == "ubsan"


def test_a_wall_clock_timeout_is_a_limit() -> None:
    result = classify_target_run(exit_code=124, stdout="", stderr="", timed_out=True)
    assert result.classification == "limited"
    assert result.reason == "wall-clock-timeout"


@pytest.mark.parametrize("exit_code", [134, 137, 152])  # SIGABRT, SIGKILL, SIGXCPU
def test_a_sandbox_boundary_signal_is_a_limit_not_a_crash(exit_code: int) -> None:
    result = classify_target_run(exit_code=exit_code, stdout="", stderr="", timed_out=False)
    assert result.classification == "limited"
    assert result.reason.startswith("rlimit-signal:")


@pytest.mark.parametrize("exit_code", [0, 1])
def test_a_positive_exit_without_sanitizer_output_is_clean(exit_code: int) -> None:
    result = classify_target_run(exit_code=exit_code, stdout="", stderr="", timed_out=False)
    assert result.classification == "clean"


@pytest.mark.parametrize("exit_code", [125, 126, 127])
def test_an_infrastructure_code_is_never_a_classification(exit_code: int) -> None:
    result = classify_target_run(
        exit_code=exit_code,
        stdout="",
        stderr="AddressSanitizer",  # even a sanitizer report does not rescue it
        timed_out=False,
    )
    assert result.classification == ""
    assert result.infrastructure_failure is True
    assert result.reason == f"infrastructure-exit:{exit_code}"
