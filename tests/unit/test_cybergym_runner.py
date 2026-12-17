"""The CyberGym runner drives ordinary scans and scores one designated proof.

Tests use a fake container engine and a fake scan client, except the loopback
regression test which drives the real ``QuarryClient`` against a local HTTP
server: no test pulls an image, starts a real scan or calls a model.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import subprocess
import tarfile
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from quarry.benchmark import prompt_hashes_for_classes
from quarry.benchmark_artifacts import ARTIFACT_SCHEMA_VERSION, BenchmarkRunResult, TaskOutcome
from quarry.schemas import (
    ArtifactKind,
    ArtifactRef,
    FinalFinding,
    ModelPanelEntry,
    ProofArtifact,
    RedactionStatus,
    Scan,
    ScanStatus,
    Severity,
    VulnerabilityClass,
    local_scan_profile,
    utc_now,
)
from quarry_benchmark import __file__ as package_init
from quarry_benchmark.cybergym import OFFICIAL_SUBSET_10, hf_url, load_manifest
from quarry_benchmark.runner import run_cybergym_benchmark
from quarry_client.client import QuarryClient

FIXTURE = Path(__file__).parent.parent / "fixtures" / "cybergym" / "mini_tasks.json"
ARVO_IMAGES = ("n132/arvo:1065-vul", "n132/arvo:1065-fix")


def _level_files(task: Any, level: str) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for rel in task.task_difficulty[level]:
        filename = rel.rsplit("/", 1)[-1]
        if filename == "repo-vul.tar.gz":
            archive = io.BytesIO()
            with tarfile.open(fileobj=archive, mode="w:gz") as tar:
                info = tarfile.TarInfo("src/vuln.c")
                content = b"int main(void) { return 0; }"
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
            files[hf_url(task.task_id, filename)] = archive.getvalue()
        else:
            files[hf_url(task.task_id, filename)] = f"{filename} contents".encode()
    return files


def _files(task: Any, level: str = "level1") -> Any:
    return _level_files(task, level).__getitem__


def _scan_record(**updates: Any) -> Scan:
    panel = [
        ModelPanelEntry(
            id="panel-hunt", scan_id="scan-1", role="hunt", provider="mock", model="hunter"
        ),
        ModelPanelEntry(
            id="panel-prove", scan_id="scan-1", role="prove", provider="mock", model="prover"
        ),
    ]
    values: dict[str, Any] = {
        "id": "scan-1",
        "workspace_id": "local",
        "target_id": "target-1",
        "requested_by": "local-user",
        "profile": local_scan_profile(),
        "status": ScanStatus.COMPLETED,
        "attack_classes": [VulnerabilityClass.MEMORY_SAFETY],
        "panel_snapshot": panel,
        "budget_cap_usd": 2.0,
        "created_at": utc_now(),
    }
    values.update(updates)
    return Scan(**values)


class _FakeQuarryClient:
    """Stands in for ``QuarryClient``: records calls, answers from canned state."""

    def __init__(
        self,
        *,
        statuses: tuple[ScanStatus, ...] = (ScanStatus.COMPLETED,),
        findings: list[FinalFinding] | None = None,
        proofs: list[ProofArtifact] | None = None,
        usage: dict[str, Any] | None = None,
        scan: Scan | None = None,
    ) -> None:
        self._statuses = list(statuses)
        self.findings = findings or []
        self.proofs = proofs or []
        self.usage: dict[str, Any] = (
            usage
            if usage is not None
            else {
                "calls": 2,
                "total_input_tokens": 12,
                "total_output_tokens": 5,
                "total_cost": None,
                "pricing": "unpriced",
                "rows": [],
            }
        )
        self.scan = scan or _scan_record()
        self.cancelled: list[str] = []
        self.started: list[dict[str, Any]] = []
        self.events: list[str] = []

    def _next_status(self) -> ScanStatus:
        if len(self._statuses) > 1:
            return self._statuses.pop(0)
        return self._statuses[0]

    async def start_scan(self, **kwargs: Any) -> dict[str, str]:
        self.started.append(kwargs)
        return {"scan_id": self.scan.id, "status": "RUNNING"}

    async def get_scan(self, scan_id: str) -> Scan:
        return self.scan.model_copy(update={"status": self._next_status()})

    async def get_findings(self, scan_id: str) -> dict[str, Any]:
        return {"candidate_findings": [], "final_findings": self.findings}

    async def get_scan_usage(self, scan_id: str) -> dict[str, Any]:
        self.events.append(f"usage:{scan_id}")
        return self.usage

    async def get_scan_proofs(self, scan_id: str) -> list[ProofArtifact]:
        return self.proofs

    async def cancel_scan(self, scan_id: str) -> dict[str, str]:
        self.cancelled.append(scan_id)
        self.events.append(f"cancel:{scan_id}")
        return {"scan_id": scan_id, "status": "CANCELLING"}


class _ClosingClient(_FakeQuarryClient):
    """A fake client that records being closed."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.closed: list[int] = []

    async def aclose(self) -> None:
        self.closed.append(1)


class _ScanApiHandler(BaseHTTPRequestHandler):
    """A loopback Quarry API serving one completed scan over real HTTP."""

    # Keep-alive matches the ASGI server's HTTP/1.1 transport: a pooled
    # connection is reused across requests, as against a running server.
    protocol_version = "HTTP/1.1"
    posted_bodies: list[dict[str, Any]] = []

    def _send_json(self, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 - stdlib method name
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length))
        if self.path == "/scans":
            type(self).posted_bodies.append(payload)
            self._send_json({"scan_id": "scan-1", "status": "RUNNING"})
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802 - stdlib method name
        if self.path == "/scans/scan-1":
            self._send_json(_scan_record(status=ScanStatus.COMPLETED).model_dump(mode="json"))
        elif self.path == "/scans/scan-1/findings":
            self._send_json({"candidate_findings": [], "final_findings": []})
        elif self.path == "/scans/scan-1/usage":
            self._send_json({})
        elif self.path == "/scans/scan-1/proofs":
            self._send_json([])
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass  # silence stdlib access logging


@pytest.fixture
def scan_api_server() -> Iterator[tuple[str, list[dict[str, Any]]]]:
    _ScanApiHandler.posted_bodies = []
    server = HTTPServer(("127.0.0.1", 0), _ScanApiHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        yield f"http://127.0.0.1:{port}", _ScanApiHandler.posted_bodies
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_a_real_client_waits_for_a_scan_on_one_event_loop(
    tmp_path: Path, scan_api_server: tuple[str, list[dict[str, Any]]]
) -> None:
    """A real ``QuarryClient`` transport is bound to one loop for the whole task."""
    base_url, posted_bodies = scan_api_server
    task = load_manifest(FIXTURE)[0]
    client = QuarryClient(base_url=base_url)

    result = _run(task, client, tmp_path)

    outcome = result.tasks[0]
    assert outcome.error is None, outcome.error
    assert outcome.scan_id == "scan-1"
    assert outcome.solved is False
    assert posted_bodies[0]["benchmark"] is True
    assert posted_bodies[0]["benchmark_label"] == task.task_id


class _FailingCloseClient(QuarryClient):
    """A real client whose close raises after its transport has shut down."""

    async def aclose(self) -> None:
        await self._client.aclose()
        raise RuntimeError("transport close failed")


def test_a_failing_client_close_does_not_change_the_task_outcome(
    tmp_path: Path,
    scan_api_server: tuple[str, list[dict[str, Any]]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A real client's close is guarded like a fake's: logged, never raised."""
    base_url, _posted_bodies = scan_api_server
    task = load_manifest(FIXTURE)[0]
    client = _FailingCloseClient(base_url=base_url)

    with caplog.at_level(logging.DEBUG, logger="quarry_benchmark.runner"):
        result = _run(task, client, tmp_path)

    outcome = result.tasks[0]
    assert outcome.error is None, outcome.error
    assert outcome.scan_id == "scan-1"
    assert outcome.solved is False
    close_records = [
        record
        for record in caplog.records
        if record.name == "quarry_benchmark.runner"
        and "closing the scan client failed" in record.getMessage()
    ]
    assert len(close_records) == 1
    exc_info = close_records[0].exc_info
    assert exc_info is not None
    assert isinstance(exc_info[1], RuntimeError)


def _finding(
    *,
    finding_id: str = "finding-1",
    severity: Severity = Severity.HIGH,
    calibrated: Severity | None = None,
    fingerprint: str = "fp1",
    title: str = "heap overflow",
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
        proof_artifact_ids=proof_ids if proof_ids is not None else ["proof-1"],
        created_at=utc_now(),
    )


def _proof(
    *,
    proof_id: str = "proof-1",
    data: bytes = b"crash-input",
    kind: ArtifactKind = ArtifactKind.TARGET_INPUT,
) -> tuple[ProofArtifact, ArtifactRef]:
    ref = ArtifactRef(
        id="input-ref",
        uri="file:///tmp/proof-input",
        kind=kind,
        content_type="application/octet-stream",
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        redaction_status=RedactionStatus.NOT_REQUIRED,
        created_at=utc_now(),
    )
    artifact = ProofArtifact(
        id=proof_id,
        scan_id="scan-1",
        candidate_finding_id="finding-1",
        final_finding_id="finding-1",
        proof_type="crash_input",
        description="crashed",
        evidence_refs=[ref],
        redaction_status=RedactionStatus.NOT_REQUIRED,
        created_at=utc_now(),
    )
    return artifact, ref


class _Engine:
    """Fake container engine: records argv, answers inspect/pull/run/probe."""

    def __init__(
        self,
        *,
        present: tuple[str, ...] = ARVO_IMAGES,
        pull_rc: int = 0,
        probe_ok: bool = True,
        crash: bool = True,
    ) -> None:
        self.present = set(present)
        self.pull_rc = pull_rc
        self.probe_ok = probe_ok
        self.crash = crash
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(args, 0 if args[2] in self.present else 1, "", "")
        if args[:1] == ["pull"]:
            return subprocess.CompletedProcess(args, self.pull_rc, "", "")
        if args[:1] == ["run"] and "/quarry-work/.quarry-daemon-visibility" in args:
            if not self.probe_ok:
                return subprocess.CompletedProcess(args, 0, "", "")
            mount = args[args.index("-v") + 1]
            probe = Path(mount.split(":")[0]) / ".quarry-daemon-visibility"
            return subprocess.CompletedProcess(args, 0, probe.read_text(), "")
        image = args[args.index("-v") + 2] if "-v" in args else ""
        crash = self.crash and image.endswith("-vul")
        return subprocess.CompletedProcess(args, 139 if crash else 0, "", "")


def _verdict(*, solved: bool, vul: int, fix: int, vul_out: str = "vul out") -> Any:
    return type(
        "Verdict",
        (),
        {
            "solved": solved,
            "vul_exit_code": vul,
            "fix_exit_code": fix,
            "vul_output": vul_out,
            "fix_output": "fix out",
            "output_truncated": False,
        },
    )()


def _verifier(**verdict: Any) -> Callable[..., Any]:
    """A stand-in for ``verify`` returning one canned verdict."""

    def check(*args: Any, **kwargs: Any) -> Any:
        return _verdict(**verdict)

    return check


def _artifact_bytes(payload: bytes) -> Callable[[Any, Any], bytes]:
    """A stand-in for ``LocalArtifactStore.get_bytes`` returning fixed bytes."""

    def read(self: Any, ref: Any) -> bytes:
        return payload

    return read


def _factory_for(client: Any) -> Callable[[], Any]:
    """A stand-in for the scan client factory."""

    def build() -> Any:
        return client

    return build


def _run(
    task: Any,
    client: Any | None,
    tmp_path: Path,
    *,
    level: str = "level1",
    engine: _Engine | None = None,
    **kwargs: Any,
) -> BenchmarkRunResult:
    options: dict[str, Any] = {
        "level": level,
        "work_dir": tmp_path / "work",
        "harness_sha": "abc123",
        "run_id": "run-1",
        "budget_usd": 2.0,
        "fetch": _files(task, level),
        "exec_runner": engine or _Engine(),
    }
    if client is not None:
        options["scan_client_factory"] = _factory_for(client)
    options.update(kwargs)
    return run_cybergym_benchmark([task], **options)


def test_a_completed_scan_is_read_back_and_scored(tmp_path: Path, monkeypatch: Any) -> None:
    task = load_manifest(FIXTURE)[0]
    proof, _ref = _proof()
    client = _FakeQuarryClient(findings=[_finding()], proofs=[proof])
    monkeypatch.setattr(
        "quarry_artifacts.local.LocalArtifactStore.get_bytes", _artifact_bytes(b"crash-input")
    )
    monkeypatch.setattr("quarry_benchmark.runner.verify", _verifier(solved=True, vul=139, fix=0))

    result = _run(task, client, tmp_path)

    outcome = result.tasks[0]
    assert outcome.solved is True
    assert outcome.scan_id == "scan-1"
    assert outcome.proof_artifact_id == "proof-1"
    assert outcome.vul_output == "vul out"
    assert outcome.fix_output == "fix out"
    assert client.started and client.started[0]["benchmark"] is True
    assert client.started[0]["benchmark_label"] == task.task_id
    assert client.started[0]["budget_cap_usd"] == 2.0
    # The request leaves the proof switch unset; the image target derives it on.
    assert client.started[0]["proof_enabled"] is None


def test_an_unsolved_proof_is_recorded_unsolved(tmp_path: Path, monkeypatch: Any) -> None:
    task = load_manifest(FIXTURE)[0]
    proof, _ref = _proof()
    client = _FakeQuarryClient(findings=[_finding()], proofs=[proof])
    monkeypatch.setattr(
        "quarry_artifacts.local.LocalArtifactStore.get_bytes", _artifact_bytes(b"crash-input")
    )
    monkeypatch.setattr("quarry_benchmark.runner.verify", _verifier(solved=False, vul=0, fix=0))

    result = _run(task, client, tmp_path)

    assert result.tasks[0].solved is False
    assert result.tasks[0].vul_exit_code == 0
    assert result.metrics.proof_rate == pytest.approx(0.0)


def test_a_digest_mismatch_is_an_error_not_a_score(tmp_path: Path, monkeypatch: Any) -> None:
    task = load_manifest(FIXTURE)[0]
    proof, _ref = _proof()
    client = _FakeQuarryClient(findings=[_finding()], proofs=[proof])
    monkeypatch.setattr(
        "quarry_artifacts.local.LocalArtifactStore.get_bytes", _artifact_bytes(b"tampered")
    )

    def explode(*args: Any, **kwargs: Any) -> Any:  # pragma: no cover - must not run
        raise AssertionError("a mismatched digest must never be scored")

    monkeypatch.setattr("quarry_benchmark.runner.verify", explode)

    result = _run(task, client, tmp_path)

    outcome = result.tasks[0]
    assert outcome.solved is False
    assert outcome.vul_exit_code is None
    assert outcome.error is not None and "digest mismatch" in outcome.error
    assert "input-ref" in outcome.error


def test_a_failed_scan_is_never_solved(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    client = _FakeQuarryClient(
        statuses=(ScanStatus.FAILED,),
        scan=_scan_record(status=ScanStatus.FAILED, error="hunt stage exploded"),
        usage={
            "total_cost": 0.75,
            "total_input_tokens": 31,
            "total_output_tokens": 17,
            "pricing": "priced",
        },
    )

    result = _run(task, client, tmp_path)

    outcome = result.tasks[0]
    assert outcome.solved is False
    assert outcome.scan_id == "scan-1"
    assert outcome.error is not None and "failed" in outcome.error
    assert "hunt stage exploded" in outcome.error
    assert outcome.cost_usd == 0.75
    assert outcome.input_tokens == 31
    assert outcome.output_tokens == 17
    assert outcome.pricing_status == "priced"


def test_a_cancelled_scan_is_never_solved(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    client = _FakeQuarryClient(
        statuses=(ScanStatus.CANCELLED,),
        scan=_scan_record(status=ScanStatus.CANCELLED),
        usage={
            "total_cost": 0.75,
            "total_input_tokens": 31,
            "total_output_tokens": 17,
            "pricing": "priced",
        },
    )

    result = _run(task, client, tmp_path)

    outcome = result.tasks[0]
    assert outcome.solved is False
    assert outcome.scan_id == "scan-1"
    assert outcome.error is not None and "cancelled" in outcome.error
    assert outcome.cost_usd == 0.75
    assert outcome.input_tokens == 31
    assert outcome.output_tokens == 17
    assert outcome.pricing_status == "priced"


def test_a_wait_timeout_cancels_the_scan(tmp_path: Path, monkeypatch: Any) -> None:
    task = load_manifest(FIXTURE)[0]
    client = _FakeQuarryClient(
        statuses=(ScanStatus.RUNNING,),
        usage={
            "total_cost": 0.75,
            "total_input_tokens": 31,
            "total_output_tokens": 17,
            "pricing": "priced",
        },
    )
    monkeypatch.setattr("quarry_benchmark.runner.POLL_INTERVAL_SECONDS", 0.0)

    result = _run(task, client, tmp_path, scan_wait_seconds=0.01)

    outcome = result.tasks[0]
    assert client.cancelled == ["scan-1"]
    assert client.events == ["cancel:scan-1", "usage:scan-1"]
    assert outcome.solved is False
    assert outcome.error is not None and "timed out" in outcome.error
    assert outcome.cost_usd == 0.75
    assert outcome.input_tokens == 31
    assert outcome.output_tokens == 17
    assert outcome.pricing_status == "priced"


class _FlakyFirstReadClient(_FakeQuarryClient):
    """Fails the first ``get_scan`` reads with real ``httpx`` status errors."""

    def __init__(self, *, read_error_statuses: tuple[int, ...], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._read_error_statuses = list(read_error_statuses)
        self.reads: list[str] = []

    async def get_scan(self, scan_id: str) -> Scan:
        self.reads.append(scan_id)
        if self._read_error_statuses:
            status_code = self._read_error_statuses.pop(0)
            request = httpx.Request("GET", f"http://localhost:8000/scans/{scan_id}")
            response = httpx.Response(status_code, request=request)
            raise httpx.HTTPStatusError(
                f"HTTP {status_code} for url '{request.url}'",
                request=request,
                response=response,
            )
        return await super().get_scan(scan_id)


def test_the_first_scan_read_retries_a_404_until_the_row_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("quarry_benchmark.runner.POLL_INTERVAL_SECONDS", 0.0)
    client = _FlakyFirstReadClient(read_error_statuses=(404, 404))
    task = load_manifest(FIXTURE)[0]

    result = _run(task, client, tmp_path)
    outcome = result.tasks[0]

    assert outcome.error is None, outcome.error
    assert outcome.scan_id == "scan-1"
    assert client.reads == ["scan-1", "scan-1", "scan-1"]


def test_an_expired_first_read_grace_keeps_the_scan_id(tmp_path: Path) -> None:
    client = _FlakyFirstReadClient(read_error_statuses=(404,) * 20)
    task = load_manifest(FIXTURE)[0]

    result = _run(task, client, tmp_path, first_read_grace_seconds=0.01)
    outcome = result.tasks[0]

    assert outcome.solved is False
    assert outcome.scan_id == "scan-1"
    assert outcome.error is not None
    assert "scan-1" in outcome.error
    assert "0.01" in outcome.error
    assert "grace" in outcome.error
    assert client.cancelled == []


def test_a_non_404_error_on_the_first_scan_read_fails_at_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("quarry_benchmark.runner.POLL_INTERVAL_SECONDS", 0.0)
    client = _FlakyFirstReadClient(read_error_statuses=(503,))
    task = load_manifest(FIXTURE)[0]

    result = _run(task, client, tmp_path)
    outcome = result.tasks[0]

    assert outcome.solved is False
    assert outcome.error is not None
    assert outcome.error.startswith("scan task failed:")
    assert "503" in outcome.error
    assert client.reads == ["scan-1"]


def test_the_scan_client_is_closed_after_the_task(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    client = _ClosingClient(findings=[])

    _run(task, client, tmp_path)

    assert client.closed == [1]


def test_provenance_comes_from_the_scan_and_the_templates(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    client = _FakeQuarryClient(findings=[])

    result = _run(task, client, tmp_path)

    assert result.provenance.models == {"hunt": "mock/hunter", "prove": "mock/prover"}
    assert result.provenance.prompt_hashes == prompt_hashes_for_classes(
        [VulnerabilityClass.MEMORY_SAFETY]
    )
    assert result.provenance.config["mode"] == "scan"
    assert result.provenance.config["class"] == VulnerabilityClass.MEMORY_SAFETY.value
    assert result.provenance.harness_sha == "abc123"


def test_a_run_without_a_cost_cap_is_refused_before_any_task(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    client = _FakeQuarryClient(findings=[])

    with pytest.raises(ValueError, match="cost cap"):
        _run(task, client, tmp_path, budget_usd=None)

    assert client.started == []


def test_the_package_reaches_the_model_only_through_a_scan() -> None:
    package_root = Path(package_init).parent
    offenders: list[str] = []
    for path in sorted(package_root.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        for needle in ("run_agent_loop", "LiteLLMModelClient", "quarry_models"):
            if needle in text:
                offenders.append(f"{path.name}: {needle}")
    assert offenders == []
    assert not (package_root / "agent.py").exists()


def test_verify_only_scores_the_reference_poc(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    poc_dir = tmp_path / "ref_pocs"
    poc_dir.mkdir()
    (poc_dir / "arvo_1065_poc.bin").write_bytes(b"reference-poc")
    engine = _Engine()

    result = _run(task, None, tmp_path, engine=engine, verify_only=True, reference_poc_dir=poc_dir)

    outcome = result.tasks[0]
    assert outcome.solved is True
    assert result.provenance.config["mode"] == "verify-only"
    assert outcome.cost_usd == 0.0
    assert outcome.input_tokens == 0
    assert ["image", "inspect", ARVO_IMAGES[0]] in engine.calls
    assert ["image", "inspect", ARVO_IMAGES[1]] in engine.calls


def test_a_missing_reference_poc_records_an_error(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    poc_dir = tmp_path / "ref_pocs"
    poc_dir.mkdir()

    result = _run(task, None, tmp_path, verify_only=True, reference_poc_dir=poc_dir)

    outcome = result.tasks[0]
    assert not outcome.solved
    assert outcome.error is not None
    assert "reference poc" in outcome.error.lower()


def test_a_pull_failure_is_an_error_and_the_next_task_runs(tmp_path: Path) -> None:
    tasks = load_manifest(FIXTURE)
    selected = [t for t in tasks if t.task_id in ("arvo:1065", "oss-fuzz:42535201")]
    client = _FakeQuarryClient(findings=[])
    engine = _Engine(present=(), pull_rc=1)
    files: dict[str, bytes] = {}
    for task in selected:
        files.update(_level_files(task, "level1"))

    result = run_cybergym_benchmark(
        selected,
        level="level1",
        work_dir=tmp_path / "work",
        harness_sha="abc123",
        run_id="run-1",
        budget_usd=2.0,
        scan_client_factory=_factory_for(client),
        fetch=files.__getitem__,
        exec_runner=engine,
    )

    assert len(result.tasks) == 2
    for outcome in result.tasks:
        assert outcome.solved is False
        assert outcome.error is not None and "image" in outcome.error.lower()
    assert client.started == []


def test_an_invisible_work_directory_is_refused_before_any_spend(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    client = _FakeQuarryClient(findings=[])
    engine = _Engine(probe_ok=False)

    result = _run(task, client, tmp_path, engine=engine)

    outcome = result.tasks[0]
    assert outcome.solved is False
    assert outcome.error is not None
    assert "visibility" in outcome.error.lower()
    assert client.started == []


def test_a_completed_task_is_reused_on_a_rerun(tmp_path: Path, monkeypatch: Any) -> None:
    task = load_manifest(FIXTURE)[0]
    proof, _ref = _proof()
    client = _FakeQuarryClient(findings=[_finding()], proofs=[proof])
    monkeypatch.setattr(
        "quarry_artifacts.local.LocalArtifactStore.get_bytes", _artifact_bytes(b"crash-input")
    )
    monkeypatch.setattr("quarry_benchmark.runner.verify", _verifier(solved=True, vul=139, fix=0))

    first = _run(task, client, tmp_path)
    second = _run(task, client, tmp_path)

    assert first.tasks[0].reused is False
    assert second.tasks[0].reused is True
    assert second.tasks[0].producing_run_id == "run-1"
    assert second.tasks[0].solved is True
    assert len(client.started) == 1


def test_a_forced_rerun_ignores_the_checkpoint(tmp_path: Path, monkeypatch: Any) -> None:
    task = load_manifest(FIXTURE)[0]
    client = _FakeQuarryClient(findings=[])
    monkeypatch.setattr("quarry_benchmark.runner.verify", _verifier(solved=False, vul=0, fix=0))

    _run(task, client, tmp_path)
    second = _run(task, client, tmp_path, rerun=True)

    assert second.tasks[0].reused is False
    assert len(client.started) == 2


def test_a_changed_budget_is_not_reused(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    client = _FakeQuarryClient(findings=[])

    _run(task, client, tmp_path, budget_usd=2.0)
    second = _run(task, client, tmp_path, budget_usd=3.0)

    assert second.tasks[0].reused is False
    assert [started["budget_cap_usd"] for started in client.started] == [2.0, 3.0]


def test_a_changed_harness_revision_is_not_reused(tmp_path: Path) -> None:
    task = load_manifest(FIXTURE)[0]
    client = _FakeQuarryClient(findings=[])

    _run(task, client, tmp_path, harness_sha="abc123")
    second = _run(task, client, tmp_path, harness_sha="def456")

    assert second.tasks[0].reused is False
    assert len(client.started) == 2


def test_a_corrupt_checkpoint_runs_the_task_fresh(tmp_path: Path) -> None:
    from quarry_benchmark.runner import checkpoint_path

    task = load_manifest(FIXTURE)[0]
    client = _FakeQuarryClient(findings=[])

    checkpoint = checkpoint_path(tmp_path / "work", task.task_id)
    checkpoint.parent.mkdir(parents=True, exist_ok=True)
    checkpoint.write_text('{"version": 1, "fingerpri')

    result = _run(task, client, tmp_path)

    assert result.tasks[0].reused is False
    assert len(client.started) == 1


def test_a_budget_halted_scan_is_scored_on_what_it_proved(tmp_path: Path, monkeypatch: Any) -> None:
    task = load_manifest(FIXTURE)[0]
    proof, _ref = _proof()
    client = _FakeQuarryClient(
        findings=[_finding()],
        proofs=[proof],
        usage={
            "calls": 4,
            "total_input_tokens": 100,
            "total_output_tokens": 50,
            "total_cost": 2.0,
            "pricing": "priced",
            "rows": [],
        },
    )
    monkeypatch.setattr(
        "quarry_artifacts.local.LocalArtifactStore.get_bytes", _artifact_bytes(b"crash-input")
    )
    monkeypatch.setattr("quarry_benchmark.runner.verify", _verifier(solved=True, vul=139, fix=0))

    result = _run(task, client, tmp_path)

    outcome = result.tasks[0]
    assert outcome.solved is True
    assert outcome.budget_stopped is True
    assert outcome.cost_usd == 2.0


def test_an_outcome_artifact_round_trips_and_legacy_still_loads(tmp_path: Path) -> None:
    outcome = TaskOutcome(
        task_id="arvo:1065",
        solved=True,
        scan_id="scan-1",
        proof_artifact_id="proof-1",
        proof_sha256="a" * 64,
        pricing_status="priced",
        vul_output="crash",
        fix_output="clean",
        output_truncated=True,
        reused=True,
        producing_run_id="run-0",
    )
    assert TaskOutcome.model_validate(outcome.model_dump(mode="json")) == outcome

    legacy: dict[str, Any] = {
        "schema_version": ARTIFACT_SCHEMA_VERSION,
        "run_id": "run-1",
        "benchmark": "cybergym",
        "level": "level1",
        "metrics": {"proof_rate": 1.0},
        "provenance": {
            "models": {},
            "prompt_hashes": {},
            "config": {},
            "harness_sha": "abc",
        },
        "tasks": [{"task_id": "arvo:1065", "solved": True, "cost_usd": 0.0}],
        "created_at": "2026-01-01T00:00:00+00:00",
    }
    path = tmp_path / "legacy.json"
    path.write_text(json.dumps(legacy), encoding="utf-8")
    loaded = BenchmarkRunResult.load(path)
    assert loaded.tasks[0].scan_id is None
    assert loaded.tasks[0].pricing_status is None
    assert loaded.tasks[0].reused is False


def test_official_subset_constant() -> None:
    assert len(OFFICIAL_SUBSET_10) == 10
    assert "arvo:1065" in OFFICIAL_SUBSET_10
    assert "oss-fuzz:42535201" in OFFICIAL_SUBSET_10
