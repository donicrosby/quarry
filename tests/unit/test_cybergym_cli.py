"""The `quarry benchmark cybergym` command: explicit identity, no machine paths.

The command drives ordinary scans through the client SDK, so these tests fake the
client and the container engine. No test pulls an image or calls a model.
"""

from __future__ import annotations

import inspect
import io
import json
import re
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from quarry.schemas import ScanStatus, local_scan_profile, utc_now
from quarry_benchmark.cybergym import hf_url
from quarry_cli.main import app, benchmark_cybergym

runner = CliRunner()
FIXTURE = Path(__file__).parent.parent / "fixtures" / "cybergym" / "mini_tasks.json"
IMAGES = ("n132/arvo:1065-vul", "n132/arvo:1065-fix")


def _strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def _fetch_map() -> dict[str, bytes]:
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    files: dict[str, bytes] = {}
    for task in raw:
        for rel in task["task_difficulty"]["level1"]:
            filename = rel.rsplit("/", 1)[-1]
            if filename == "repo-vul.tar.gz":
                buffer = io.BytesIO()
                with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
                    info = tarfile.TarInfo("src/vuln.c")
                    payload = b"int main(void) { return 0; }"
                    info.size = len(payload)
                    tar.addfile(info, io.BytesIO(payload))
                files[hf_url(task["task_id"], filename)] = buffer.getvalue()
            else:
                files[hf_url(task["task_id"], filename)] = b"description"
    return files


class _FakeClient:
    """A completed scan with no findings: the task is unsolved but well reported."""

    def __init__(self, usage: dict[str, Any]) -> None:
        self.usage = usage

    async def start_scan(self, **kwargs: Any) -> dict[str, str]:
        self.request = kwargs
        return {"scan_id": "scan-1", "status": "RUNNING"}

    async def get_scan(self, scan_id: str) -> Any:
        from quarry.schemas import Scan

        return Scan(
            id="scan-1",
            workspace_id="local",
            target_id="target-1",
            requested_by="local-user",
            profile=local_scan_profile(),
            status=ScanStatus.COMPLETED,
            created_at=utc_now(),
        )

    async def get_findings(self, scan_id: str) -> dict[str, Any]:
        return {"candidate_findings": [], "final_findings": []}

    async def get_scan_usage(self, scan_id: str) -> dict[str, Any]:
        return self.usage

    async def get_scan_proofs(self, scan_id: str) -> list[Any]:
        return []

    async def cancel_scan(self, scan_id: str) -> dict[str, str]:
        return {"scan_id": scan_id, "status": "CANCELLING"}


def _engine(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    if args[:2] == ["image", "inspect"]:
        return subprocess.CompletedProcess(args, 0, "", "")
    if args[:1] == ["run"] and "--rm" in args:
        mount = args[args.index("-v") + 1]
        probe = Path(mount.split(":")[0]) / ".quarry-daemon-visibility"
        return subprocess.CompletedProcess(args, 0, probe.read_text(), "")
    return subprocess.CompletedProcess(args, 0, "", "")


def _base_args(tmp_path: Path) -> list[str]:
    return [
        "benchmark",
        "cybergym",
        "--manifest",
        str(FIXTURE),
        "--subset",
        "arvo:1065",
        "--level",
        "level1",
        "--work-dir",
        str(tmp_path / "work"),
        "--run-id",
        "run-1",
    ]


def _patch_backend(monkeypatch: pytest.MonkeyPatch, usage: dict[str, Any]) -> _FakeClient:
    import quarry_benchmark.runner as runner_mod

    files = _fetch_map()
    client = _FakeClient(usage)
    monkeypatch.setattr(runner_mod, "httpx_fetch", files.__getitem__)
    monkeypatch.setattr(runner_mod, "git_sha", lambda: "deadbeef")
    monkeypatch.setattr(runner_mod, "docker_available", lambda: True)
    monkeypatch.setattr(runner_mod, "_docker_exec_runner", _engine)
    monkeypatch.setattr(runner_mod, "_default_client", lambda: client)
    return client


def test_missing_run_id_is_refused_by_name(tmp_path: Path) -> None:
    args = _base_args(tmp_path)
    index = args.index("--run-id")
    del args[index : index + 2]

    result = runner.invoke(app, args)
    clean = _strip_ansi(result.output)

    assert result.exit_code != 0
    assert "run-id" in clean


def test_missing_manifest_is_refused_by_name(tmp_path: Path) -> None:
    args = _base_args(tmp_path)
    index = args.index("--manifest")
    del args[index : index + 2]

    result = runner.invoke(app, args)
    clean = _strip_ansi(result.output)

    assert result.exit_code != 0
    assert "manifest" in clean


def test_missing_work_dir_is_refused_by_name(tmp_path: Path) -> None:
    args = _base_args(tmp_path)
    index = args.index("--work-dir")
    del args[index : index + 2]

    result = runner.invoke(app, args)
    clean = _strip_ansi(result.output)

    assert result.exit_code != 0
    assert "work-dir" in clean


def test_no_option_defaults_to_a_machine_path_or_caps_a_loop() -> None:
    signature = inspect.signature(benchmark_cybergym)

    for name, parameter in signature.parameters.items():
        assert name != "max_iterations"
        default = parameter.default
        value = getattr(default, "default", default)
        if isinstance(value, str):
            assert not value.startswith("/"), name
            assert value not in {"...", ""}, name

    for parameter in signature.parameters.values():
        option_names = getattr(parameter.default, "param_decls", ()) or ()
        assert "--max-iterations" not in option_names


def test_the_iteration_flag_is_gone(tmp_path: Path) -> None:
    result = runner.invoke(app, [*_base_args(tmp_path), "--max-iterations", "2"])
    clean = _strip_ansi(result.output)

    assert result.exit_code != 0
    assert "max-iterations" in clean


def test_an_unpriced_run_says_unpriced_never_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_backend(
        monkeypatch,
        {
            "calls": 3,
            "total_input_tokens": 1200,
            "total_output_tokens": 400,
            "total_cost": None,
            "pricing": "unpriced",
            "rows": [],
        },
    )

    result = runner.invoke(app, _base_args(tmp_path))
    clean = _strip_ansi(result.output)

    assert result.exit_code == 0, clean
    assert "unpriced" in clean
    assert "tokens=1200/400" in clean
    assert "cost=$0.00" not in clean
    artifacts = list((tmp_path / "work").glob("*/result.json"))
    assert len(artifacts) == 1
    data = json.loads(artifacts[0].read_text(encoding="utf-8"))
    assert data["tasks"][0]["pricing_status"] == "unpriced"
    assert data["provenance"]["harness_sha"] == "deadbeef"


def test_a_mixed_run_reports_the_priced_portion_as_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_backend(
        monkeypatch,
        {
            "calls": 2,
            "total_input_tokens": 10,
            "total_output_tokens": 5,
            "total_cost": 0.25,
            "pricing": "mixed",
            "rows": [],
        },
    )

    result = runner.invoke(app, _base_args(tmp_path))
    clean = _strip_ansi(result.output)

    assert result.exit_code == 0, clean
    assert "mixed" in clean
    assert "partial" in clean
    assert "$0.25" in clean


def test_a_priced_run_reports_its_cost(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_backend(
        monkeypatch,
        {
            "calls": 2,
            "total_input_tokens": 10,
            "total_output_tokens": 5,
            "total_cost": 0.5,
            "pricing": "priced",
            "rows": [],
        },
    )

    result = runner.invoke(app, _base_args(tmp_path))
    clean = _strip_ansi(result.output)

    assert result.exit_code == 0, clean
    assert "$0.50" in clean
    assert "partial" not in clean


def test_the_rerun_switch_is_accepted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_backend(
        monkeypatch,
        {
            "calls": 0,
            "total_input_tokens": 0,
            "total_output_tokens": 0,
            "total_cost": None,
            "pricing": "unpriced",
            "rows": [],
        },
    )

    result = runner.invoke(app, [*_base_args(tmp_path), "--rerun"])
    clean = _strip_ansi(result.output)

    assert result.exit_code == 0, clean
    assert "run-1" in clean


def test_a_missing_manifest_file_exits_nonzero(tmp_path: Path) -> None:
    args = _base_args(tmp_path)
    args[args.index("--manifest") + 1] = str(tmp_path / "nope.json")

    result = runner.invoke(app, args)
    clean = _strip_ansi(result.output)

    assert result.exit_code == 1
    assert "manifest" in clean.lower()
