from __future__ import annotations

import sys
from types import ModuleType

import pytest

from quarry_activities import nproc_probe


class TestSearchProcessCount:
    def test_fake_count_is_recovered_exactly(self) -> None:
        count = 137

        def admits_fork(candidate: int) -> bool:
            return candidate > count

        assert (
            nproc_probe.search_process_count(admits_fork, 1_000, max_probes=64, budget_s=2.0)
            == count
        )

    def test_probe_budget_bounds_the_search(self) -> None:
        probes: list[int] = []

        def never_admits(candidate: int) -> bool:
            probes.append(candidate)
            return False

        with pytest.raises(nproc_probe.ProcessCountError, match="probe budget"):
            nproc_probe.search_process_count(never_admits, 1_000, max_probes=2, budget_s=2.0)

        assert len(probes) == 2

    def test_time_budget_bounds_the_search(self, monkeypatch: pytest.MonkeyPatch) -> None:
        clock = 0.0

        def advance_clock() -> float:
            nonlocal clock
            clock += 0.15
            return clock

        monkeypatch.setattr(nproc_probe.time, "monotonic", advance_clock)

        with pytest.raises(nproc_probe.ProcessCountError, match="time budget"):
            nproc_probe.search_process_count(
                lambda _candidate: False, 1_000, max_probes=64, budget_s=0.2
            )

    def test_never_admitting_probe_names_hard_limit(self) -> None:
        with pytest.raises(
            nproc_probe.ProcessCountError,
            match="no process limit up to the inherited hard limit 128 admits a fork",
        ):
            nproc_probe.search_process_count(
                lambda _candidate: False, 128, max_probes=64, budget_s=2.0
            )

    def test_fork_probe_changes_only_the_soft_limit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[tuple[int, tuple[int, int]]] = []

        def fake_setrlimit(resource_id: int, limits: tuple[int, int]) -> None:
            calls.append((resource_id, limits))

        def fake_fork() -> int:
            return 1234

        def fake_waitpid(pid: int, options: int) -> tuple[int, int]:
            return pid, 0

        fake_resource = ModuleType("resource")
        fake_resource.__dict__.update(RLIMIT_NPROC=42, setrlimit=fake_setrlimit)
        monkeypatch.setitem(sys.modules, "resource", fake_resource)
        monkeypatch.setattr(nproc_probe.os, "fork", fake_fork)
        monkeypatch.setattr(nproc_probe.os, "waitpid", fake_waitpid)

        assert nproc_probe.fork_probe(128, 2_048)
        assert calls == [(42, (128, 2_048))]

    def test_backend_names_the_process_allowance(self) -> None:
        from quarry_activities.sandbox import NPROC_ALLOWANCE

        assert NPROC_ALLOWANCE == 64
