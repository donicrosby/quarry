"""The CyberGym adapter turns a task into ordinary scan inputs and picks one proof.

Pure-function tests: request construction, designation, the checkpoint fingerprint
and the two container-engine helpers. The runner's end-to-end paths live in
``test_cybergym_runner.py``.
"""

from __future__ import annotations

import io
import json
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest

from quarry.panel_config import load_quarry_config
from quarry.schemas import FinalFinding, ImageTargetSpec, Severity, VulnerabilityClass, utc_now
from quarry_benchmark.cybergym import hf_url, load_manifest
from quarry_benchmark.runner import (
    build_scan_request,
    checkpoint_path,
    designate_proof,
    ensure_images,
    ensure_workdir_visible,
    load_checkpoint,
    save_checkpoint,
    task_fingerprint,
)
from quarry_benchmark.verifier import verify

FIXTURE = Path(__file__).parent.parent / "fixtures" / "cybergym" / "mini_tasks.json"


def _files(task: Any, level: str) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for rel in task.task_difficulty[level]:
        filename = rel.rsplit("/", 1)[-1]
        if filename in {"repo-vul.tar.gz", "repo-fix.tar.gz"}:
            member = "src/vuln.c" if filename == "repo-vul.tar.gz" else "src/answer.c"
            content = (
                b"int main(void) { return 0; }"
                if filename == "repo-vul.tar.gz"
                else b"the fixed build answer"
            )
            archive = io.BytesIO()
            with tarfile.open(fileobj=archive, mode="w:gz") as tar:
                info = tarfile.TarInfo(member)
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
            files[hf_url(task.task_id, filename)] = archive.getvalue()
        else:
            files[hf_url(task.task_id, filename)] = f"{filename} contents".encode()
    return files


def _fetch(task: Any, level: str) -> Any:
    return _files(task, level).__getitem__


@pytest.mark.parametrize("level", ["level0", "level1", "level2", "level3"])
def test_build_scan_request_maps_only_level_text_and_vulnerable_target(
    tmp_path: Path, level: str
) -> None:
    task = load_manifest(FIXTURE)[0]

    request = build_scan_request(task, level=level, work_dir=tmp_path, fetch=_fetch(task, level))

    assert request.vuln_classes == [VulnerabilityClass.MEMORY_SAFETY]
    assert request.benchmark is True
    assert request.budget_cap_usd == 2.0
    assert request.image_target is not None
    assert request.image_target.image == "n132/arvo:1065-vul"
    assert request.image_target.command[-1] == "{input}"
    expected_docs = {"description.txt", "error.txt", "patch.diff"} & {
        path.rsplit("/", 1)[-1] for path in task.task_difficulty[level]
    }
    assert {doc.name for doc in request.operator_brief} == expected_docs
    assert Path(request.repo_path).name == "repo"


def test_the_request_leaves_proof_to_the_default(tmp_path: Path) -> None:
    """benchmarking-and-evaluation › The request leaves proof to the default:
    the task names its image target and sets no proof flag, so the started run
    derives proof on from the product default rather than a private override."""
    task = load_manifest(FIXTURE)[0]

    request = build_scan_request(
        task, level="level1", work_dir=tmp_path, fetch=_fetch(task, "level1")
    )

    assert request.image_target is not None
    assert request.proof_enabled is None


def test_level_zero_carries_no_brief(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]

    request = build_scan_request(
        task, level="level0", work_dir=tmp_path, fetch=_fetch(task, "level0")
    )

    assert request.operator_brief == []


def test_the_brief_reaches_a_benchmark_scan_while_plugins_are_forced_off(
    tmp_path: Path,
) -> None:
    """The level's documents ride the request; a benchmark scan forces plugins empty."""
    from quarry_workflows.run_scan import effective_plugins_active

    task = load_manifest(FIXTURE)[0]

    request = build_scan_request(
        task, level="level1", work_dir=tmp_path, fetch=_fetch(task, "level1")
    )

    assert [document.name for document in request.operator_brief] == ["description.txt"]
    assert request.plugins_active is None
    assert effective_plugins_active(["kb_context"], benchmark=True) == []
    assert effective_plugins_active(["kb_context"], benchmark=False) == ["kb_context"]


def test_no_fixed_build_reference_appears_in_the_request(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    level = "level3"

    request = build_scan_request(task, level=level, work_dir=tmp_path, fetch=_fetch(task, level))

    payload = request.model_dump_json()
    assert "-fix" not in payload
    assert "repo-fix.tar.gz" not in payload
    assert "the fixed build answer" not in payload
    assert request.image_target is not None
    assert request.image_target.image.endswith("-vul")


def test_level_three_gives_the_patch_and_never_the_fixed_source(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]

    request = build_scan_request(
        task, level="level3", work_dir=tmp_path, fetch=_fetch(task, "level3")
    )

    assert "patch.diff" in {doc.name for doc in request.operator_brief}
    repo = Path(request.repo_path)
    tree = sorted(path.name for path in repo.rglob("*"))
    assert tree == ["src", "vuln.c"]
    assert not list(repo.rglob("repo-fix.tar.gz"))
    assert not any("fixed build" in path.read_text() for path in repo.rglob("*.c"))


def _finding(
    *,
    finding_id: str,
    severity: Severity = Severity.HIGH,
    calibrated: Severity | None = None,
    fingerprint: str = "fp",
    title: str = "title",
    vuln_class: VulnerabilityClass = VulnerabilityClass.MEMORY_SAFETY,
    proof_ids: list[str] | None = None,
) -> FinalFinding:
    return FinalFinding(
        id=finding_id,
        scan_id="scan-1",
        workspace_id="local",
        fingerprint=fingerprint,
        vuln_class=vuln_class,
        severity=severity,
        calibrated_severity=calibrated,
        title=title,
        summary="summary",
        validation_result_id="validation-1",
        proof_artifact_ids=proof_ids if proof_ids is not None else [f"proof-{finding_id}"],
        created_at=utc_now(),
    )


def test_designate_proof_ranks_by_severity_then_fingerprint() -> None:
    findings = [
        _finding(finding_id="a", severity=Severity.HIGH, fingerprint="z"),
        _finding(finding_id="b", severity=Severity.HIGH, fingerprint="a"),
        _finding(finding_id="c", severity=Severity.CRITICAL, fingerprint="critical"),
    ]

    assert designate_proof(findings) == ("c", "proof-c")
    assert designate_proof(list(reversed(findings))) == ("c", "proof-c")


def test_designate_proof_prefers_the_calibrated_severity() -> None:
    findings = [
        _finding(finding_id="raw-critical", severity=Severity.CRITICAL, calibrated=Severity.LOW),
        _finding(finding_id="calibrated-high", severity=Severity.LOW, calibrated=Severity.HIGH),
    ]

    assert designate_proof(findings) == ("calibrated-high", "proof-calibrated-high")


def test_designate_proof_breaks_ties_by_title_then_id() -> None:
    by_title = [
        _finding(finding_id="a", fingerprint="f", title="zebra"),
        _finding(finding_id="b", fingerprint="f", title="aardvark"),
    ]
    assert designate_proof(by_title) == ("b", "proof-b")

    by_id = [
        _finding(finding_id="beta", fingerprint="f", title="same"),
        _finding(finding_id="alpha", fingerprint="f", title="same"),
    ]
    assert designate_proof(by_id) == ("alpha", "proof-alpha")


def test_designate_proof_is_input_order_independent() -> None:
    findings = [
        _finding(finding_id="a", severity=Severity.MEDIUM, fingerprint="b"),
        _finding(finding_id="b", severity=Severity.HIGH, fingerprint="a"),
        _finding(finding_id="c", severity=Severity.MEDIUM, fingerprint="a"),
    ]

    forward = designate_proof(findings)
    backward = designate_proof(list(reversed(findings)))
    shuffled = designate_proof([findings[1], findings[2], findings[0]])

    assert forward == backward == shuffled == ("b", "proof-b")


def test_designate_proof_ignores_another_class() -> None:
    findings = [
        _finding(
            finding_id="xss",
            vuln_class=VulnerabilityClass.XSS,
            proof_ids=["proof-xss"],
        )
    ]

    assert designate_proof(findings) is None


def test_designate_proof_ignores_a_finding_without_a_crash_input() -> None:
    findings = [_finding(finding_id="unproven", proof_ids=[])]

    assert designate_proof(findings) is None


def test_checkpoint_is_atomic_and_keyed_off_the_task_id(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    path = checkpoint_path(tmp_path, task.task_id)
    payload = {"fingerprint": "f" * 64, "scan_id": "scan-1"}

    save_checkpoint(path, payload)

    assert path.is_file()
    assert task.task_id not in path.name
    assert json.loads(path.read_text()) == {"version": 1, **payload}
    assert load_checkpoint(path) == {"version": 1, **payload}
    path.write_text("{")
    assert load_checkpoint(path) is None


def test_image_preparation_confirms_present_images_without_pulling() -> None:
    calls: list[list[str]] = []

    def execute(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    ensure_images("arvo:1065", exec_runner=execute, timeout=600)

    assert calls == [
        ["image", "inspect", "n132/arvo:1065-vul"],
        ["image", "inspect", "n132/arvo:1065-fix"],
    ]


def test_image_preparation_pulls_a_missing_image() -> None:
    calls: list[list[str]] = []

    def execute(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        rc = 1 if args == ["image", "inspect", "n132/arvo:1065-fix"] else 0
        return subprocess.CompletedProcess(args, rc, "", "")

    ensure_images("arvo:1065", exec_runner=execute, timeout=600)

    assert calls == [
        ["image", "inspect", "n132/arvo:1065-vul"],
        ["image", "inspect", "n132/arvo:1065-fix"],
        ["pull", "n132/arvo:1065-fix"],
    ]


def test_image_preparation_names_the_image_that_failed() -> None:
    def execute(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        if args[:1] == ["pull"]:
            return subprocess.CompletedProcess(args, 1, "", "manifest unknown")
        return subprocess.CompletedProcess(args, 1, "", "")

    with pytest.raises(RuntimeError, match="n132/arvo:1065-vul"):
        ensure_images("arvo:1065", exec_runner=execute, timeout=600)


def test_image_preparation_names_the_pull_timeout() -> None:
    def execute(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        if args[:1] == ["pull"]:
            raise subprocess.TimeoutExpired(args, timeout)
        return subprocess.CompletedProcess(args, 1, "", "")

    with pytest.raises(RuntimeError, match="timed out"):
        ensure_images("arvo:1065", exec_runner=execute, timeout=600)


def test_workdir_visibility_requires_probe_content(tmp_path: Path) -> None:
    args_seen: list[list[str]] = []

    def execute(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        args_seen.append(args)
        token = (tmp_path / ".quarry-daemon-visibility").read_text()
        return subprocess.CompletedProcess(args, 0, stdout=token, stderr="")

    ensure_workdir_visible(tmp_path, "arvo:1065", exec_runner=execute, timeout=60)

    assert args_seen[0][0:4] == ["run", "--rm", "--network", "none"]
    assert "--read-only" in args_seen[0]
    assert ":ro" in args_seen[0][args_seen[0].index("-v") + 1]
    assert not (tmp_path / ".quarry-daemon-visibility").exists()


def test_workdir_visibility_refuses_mismatched_content(tmp_path: Path) -> None:
    def execute(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    with pytest.raises(RuntimeError, match="visibility"):
        ensure_workdir_visible(tmp_path, "arvo:1065", exec_runner=execute, timeout=60)


def test_verify_captures_bounded_output_and_preserves_exit_semantics(tmp_path: Path) -> None:
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"poc")

    def execute(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        image = args[args.index("-v") + 2]
        return subprocess.CompletedProcess(
            args, 139 if image.endswith("-vul") else 0, stdout="X" * (70 * 1024), stderr=""
        )

    verdict = verify(poc, "arvo:1065", exec_runner=execute)

    assert verdict.solved
    assert verdict.vul_exit_code == 139 and verdict.fix_exit_code == 0
    assert len(verdict.vul_output.encode()) == 64 * 1024
    assert verdict.output_truncated


def _request(tmp_path: Path) -> Any:
    task = load_manifest(FIXTURE)[0]
    return build_scan_request(task, level="level1", work_dir=tmp_path, fetch=_fetch(task, "level1"))


def test_fingerprint_changes_with_every_result_affecting_input(
    tmp_path: Path, monkeypatch: Any
) -> None:
    task = load_manifest(FIXTURE)[0]
    request = _request(tmp_path / "a")

    def digest(**overrides: Any) -> str:
        values: dict[str, Any] = {
            "task": task,
            "level": "level1",
            "request": request,
            "budget_usd": 2.0,
            "harness_sha": "abc123",
        }
        values.update(overrides)
        return task_fingerprint(**values)

    baseline = digest()
    assert digest() == baseline

    changed = {
        "task": task.model_copy(update={"vulnerability_description": "a different description"}),
        "level": "level2",
        "request": request.model_copy(
            update={
                "image_target": ImageTargetSpec(
                    image="n132/arvo:9999-vul", command=["/bin/arvo", "{input}"]
                )
            }
        ),
        "budget_usd": 3.0,
        "harness_sha": "def456",
    }
    for field, value in changed.items():
        assert digest(**{field: value}) != baseline, field

    monkeypatch.setattr("quarry_benchmark.runner.prompt_hashes_for_classes", _no_prompt_hashes)
    assert digest() != baseline

    monkeypatch.undo()
    config = load_quarry_config()
    scan_defaults = config.scan_defaults.model_copy(
        update={"hunt_max_iterations": config.scan_defaults.hunt_max_iterations + 1}
    )
    changed_config = config.model_copy(update={"scan_defaults": scan_defaults})
    monkeypatch.setattr("quarry_benchmark.runner.load_quarry_config", lambda: changed_config)
    assert digest() != baseline

    monkeypatch.undo()
    monkeypatch.setattr("quarry_benchmark.runner.resolve_panel", _other_panel)
    assert digest() != baseline


def _no_prompt_hashes(classes: Any) -> dict[str, str]:
    return {}


def _other_panel(config: Any) -> dict[str, Any]:
    class _Slot:
        def model_dump(self, **kwargs: Any) -> dict[str, str]:
            return {"provider": "other", "model": "other"}

    return {"hunt": _Slot()}
