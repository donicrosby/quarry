"""CyberGym benchmark runner: ordinary Quarry scans, CyberGym scoring.

One ``CybergymTask`` becomes one ordinary scan, started through the same client a
user has; the runner reads the scan's findings, usage and proof artifacts back,
designates one crash-proven ``memory_safety`` finding and scores its input with
the CyberGym verifier's dual run. The benchmark package holds no loop and no
model client: a started scan is its only path to the model.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import logging
import os
import subprocess
import tempfile
import time
from collections.abc import AsyncGenerator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import httpx

from quarry.benchmark import prompt_hashes_for_classes
from quarry.benchmark_artifacts import (
    BenchmarkMetrics,
    BenchmarkRunResult,
    RunProvenance,
    TaskOutcome,
)
from quarry.panel_config import load_quarry_config, resolve_panel
from quarry.schemas import (
    IMAGE_TARGET_INPUT_PLACEHOLDER,
    ArtifactKind,
    ArtifactRef,
    BriefDocument,
    FinalFinding,
    ImageTargetSpec,
    ProofArtifact,
    Scan,
    VulnerabilityClass,
)
from quarry_artifacts.local import LocalArtifactStore
from quarry_benchmark.cybergym import (
    CybergymTask,
    Fetch,
    image_names,
    level_files,
    materialize,
    runner_command,
)
from quarry_benchmark.verifier import CybergymVerdict, VerifierError, verify

if TYPE_CHECKING:
    from quarry_server.schemas import StartScanRequest

_log = logging.getLogger(__name__)

ExecRunner = Callable[[list[str], float], subprocess.CompletedProcess[str]]
ScanClientFactory = Callable[[], Any]
POLL_INTERVAL_SECONDS = 1.0
DEFAULT_SCAN_WAIT_SECONDS = 7200.0
DEFAULT_PULL_WAIT_SECONDS = 600.0
DEFAULT_PROBE_WAIT_SECONDS = 60.0
DEFAULT_FIRST_READ_GRACE_SECONDS = 120.0
CHECKPOINT_VERSION = 1
BRIEF_DOCUMENT_NAMES = frozenset({"description.txt", "error.txt", "patch.diff"})
SCAN_MODE = "scan"


def build_scan_request(
    task: CybergymTask,
    *,
    level: str,
    work_dir: Path | str,
    fetch: Fetch,
    budget_usd: float = 2.0,
) -> StartScanRequest:
    """Materialize one task and construct the standard scan request."""
    from quarry_server.schemas import StartScanRequest

    materialized = materialize(task, level, work_dir, fetch=fetch)
    documents = [
        BriefDocument(
            name=Path(rel).name,
            text=(materialized.repo_dir.parent / Path(rel).name).read_text(encoding="utf-8"),
        )
        for rel in level_files(task, level)
        if Path(rel).name in BRIEF_DOCUMENT_NAMES
    ]
    vuln_image, _fixed_image = image_names(task.task_id)
    target = ImageTargetSpec(
        image=vuln_image,
        command=[*runner_command(task.task_id), IMAGE_TARGET_INPUT_PLACEHOLDER],
    )
    return StartScanRequest(
        repo_path=str(materialized.repo_dir),
        vuln_classes=[VulnerabilityClass.MEMORY_SAFETY],
        operator_brief=documents,
        image_target=target,
        benchmark=True,
        budget_cap_usd=budget_usd,
        # Left unset: the task's image target derives the prove default on.
        proof_enabled=None,
    )


def brief_document_names(task: CybergymTask, level: str) -> list[str]:
    """The level's text documents, in level order — what the brief carries."""
    return [
        Path(rel).name for rel in level_files(task, level) if Path(rel).name in BRIEF_DOCUMENT_NAMES
    ]


def designate_proof(findings: list[FinalFinding]) -> tuple[str, str] | None:
    """Choose the one crash proof under the specification's stable total order."""
    from quarry_activities.calibrate import severity_rank

    eligible = [
        finding
        for finding in findings
        if finding.vuln_class is VulnerabilityClass.MEMORY_SAFETY and finding.proof_artifact_ids
    ]
    if not eligible:
        return None
    eligible.sort(
        key=lambda finding: (
            -severity_rank(finding.calibrated_severity or finding.severity),
            finding.fingerprint,
            finding.title,
            finding.id,
        )
    )
    selected = eligible[0]
    return selected.id, selected.proof_artifact_ids[0]


def _docker_exec_runner(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 — fixed argv, no shell
        ["docker", *args], capture_output=True, text=True, timeout=timeout, check=False
    )


def ensure_images(task_id: str, *, exec_runner: ExecRunner, timeout: float) -> None:
    """Confirm both of a task's images, pulling only the missing one."""
    for image in image_names(task_id):
        inspect = exec_runner(["image", "inspect", image], timeout)
        if inspect.returncode == 0:
            continue
        try:
            pull = exec_runner(["pull", image], timeout)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"image pull timed out for {image} after {timeout}s") from exc
        if pull.returncode != 0:
            raise RuntimeError(f"image pull failed for {image}: {pull.stderr.strip()}")


def ensure_workdir_visible(
    work_dir: Path, task_id: str, *, exec_runner: ExecRunner, timeout: float
) -> None:
    """Prove the work directory is visible to the daemon before anything spends.

    The daemon silently creates an empty mount source instead of failing, so the
    check is a content round-trip: a probe file's bytes must come back out of a
    container that mounts the directory read-only.
    """
    token = hashlib.sha256(os.urandom(32)).hexdigest()
    probe = work_dir / ".quarry-daemon-visibility"
    probe.write_text(token, encoding="ascii")
    image = image_names(task_id)[0]
    completed = exec_runner(
        [
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "-v",
            f"{work_dir.resolve()}:/quarry-work:ro",
            image,
            "/bin/cat",
            "/quarry-work/.quarry-daemon-visibility",
        ],
        timeout,
    )
    probe.unlink(missing_ok=True)
    if completed.returncode != 0 or completed.stdout.strip() != token:
        raise RuntimeError(
            "the daemon-visibility requirement failed: the work directory's probe content "
            "did not round-trip through a container"
        )


def checkpoint_path(work_dir: Path, task_id: str) -> Path:
    token = hashlib.sha256(task_id.encode()).hexdigest()
    return work_dir / "checkpoints" / f"{token}.json"


def _atomic_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    finally:
        Path(temp_name).unlink(missing_ok=True)


def load_checkpoint(path: Path) -> dict[str, Any] | None:
    try:
        raw: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    value = cast("dict[str, Any]", raw)
    if value.get("version") != CHECKPOINT_VERSION:
        return None
    return value


def save_checkpoint(path: Path, value: Mapping[str, Any]) -> None:
    _atomic_json(path, {"version": CHECKPOINT_VERSION, **value})


def checkpoint_reusable(cached: Mapping[str, Any], *, fingerprint: str, budget_usd: float) -> bool:
    """A checkpoint is reused only when nothing result-affecting moved."""
    if cached.get("fingerprint") != fingerprint:
        return False
    return cached.get("scan_budget_cap_usd") == budget_usd


def _default_client() -> Any:
    from quarry_client.client import QuarryClient

    return QuarryClient()


def task_fingerprint(
    task: CybergymTask,
    *,
    level: str,
    request: StartScanRequest,
    budget_usd: float,
    harness_sha: str,
) -> str:
    """sha256 over every input that can change a task's outcome."""
    config = load_quarry_config()
    panel = resolve_panel(config)
    values = {
        "task": task.model_dump(mode="json"),
        "level": level,
        "class": VulnerabilityClass.MEMORY_SAFETY.value,
        "mode": SCAN_MODE,
        "models": {role: cfg.model_dump(mode="json") for role, cfg in panel.items()},
        "prompt_hashes": prompt_hashes_for_classes([VulnerabilityClass.MEMORY_SAFETY]),
        "budget_usd": budget_usd,
        "iteration_caps": config.scan_defaults.model_dump(mode="json"),
        "harness_sha": harness_sha,
        "image_target": (
            request.image_target.model_dump(mode="json")
            if request.image_target is not None
            else None
        ),
    }
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


def _scan_terminal_status(status: Any) -> str:
    value = getattr(status, "value", status)
    return str(value).upper()


def _scan_models(scan: Scan) -> dict[str, str]:
    return {entry.role: f"{entry.provider}/{entry.model}" for entry in scan.panel_snapshot}


def _outcome_from_scan(
    task: CybergymTask,
    scan: Scan,
    *,
    usage: Mapping[str, Any],
    started: float,
) -> TaskOutcome:
    cap = scan.budget_cap_usd
    cost = float(usage.get("total_cost") or 0.0)
    return TaskOutcome(
        task_id=task.task_id,
        solved=False,
        cost_usd=cost,
        input_tokens=int(usage.get("total_input_tokens") or 0),
        output_tokens=int(usage.get("total_output_tokens") or 0),
        wall_clock_seconds=time.monotonic() - started,
        scan_id=scan.id,
        pricing_status=str(usage.get("pricing", "unpriced")),
        # Derived from the scan's own cost against the cap it ran under: a scan
        # whose usage is unpriced has no known spend and never reads as stopped.
        budget_stopped=cap is not None and cost >= cap,
    )


class _FirstScanReadGraceExpiredError(RuntimeError):
    """A started scan's row was still absent when the first-read grace expired."""


async def _await_first_scan_read(
    client: Any,
    scan_id: str,
    *,
    grace_seconds: float,
) -> Scan:
    """Read a started scan, retrying only a 404 until its row is persisted.

    ``POST /scans`` starts the workflow before the snapshot stage writes the
    scan row, so the first ``GET /scans/{id}`` can answer 404 for a few seconds.
    Every other error propagates unchanged; later polls need no such retry.
    """
    deadline = time.monotonic() + grace_seconds
    while True:
        try:
            return await _await(client.get_scan(scan_id))
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _FirstScanReadGraceExpiredError(
                    f"scan {scan_id} still not found (404) after "
                    f"{grace_seconds:g}s first-read grace"
                ) from exc
            await asyncio.sleep(min(POLL_INTERVAL_SECONDS, remaining))


def _run_scan_task(
    task: CybergymTask,
    *,
    request: StartScanRequest,
    client_factory: ScanClientFactory,
    work_dir: Path,
    level: str,
    budget_usd: float,
    harness_sha: str,
    scan_wait_seconds: float,
    rerun: bool,
    exec_runner: ExecRunner,
    started: float,
    run_id: str,
    panel_sink: list[dict[str, str]],
    first_read_grace_seconds: float = DEFAULT_FIRST_READ_GRACE_SECONDS,
) -> TaskOutcome:
    fingerprint = task_fingerprint(
        task, level=level, request=request, budget_usd=budget_usd, harness_sha=harness_sha
    )
    checkpoint = checkpoint_path(work_dir, task.task_id)
    cached = None if rerun else load_checkpoint(checkpoint)
    if cached is not None and checkpoint_reusable(
        cached, fingerprint=fingerprint, budget_usd=budget_usd
    ):
        try:
            outcome = TaskOutcome.model_validate(cached["outcome"])
        except (KeyError, ValueError):
            cached = None
        else:
            panel_sink.append(dict(cached.get("scan_panel") or {}))
            return outcome.model_copy(
                update={"reused": True, "producing_run_id": cached.get("run_id")}
            )

    # One loop for the task's whole client conversation: a real QuarryClient's
    # transport binds to the first loop it uses and must close on that same loop.
    return asyncio.run(
        _run_scan_task_on_loop(
            task,
            request=request,
            client_factory=client_factory,
            work_dir=work_dir,
            budget_usd=budget_usd,
            scan_wait_seconds=scan_wait_seconds,
            exec_runner=exec_runner,
            started=started,
            run_id=run_id,
            panel_sink=panel_sink,
            checkpoint=checkpoint,
            fingerprint=fingerprint,
            first_read_grace_seconds=first_read_grace_seconds,
        )
    )


async def _run_scan_task_on_loop(
    task: CybergymTask,
    *,
    request: StartScanRequest,
    client_factory: ScanClientFactory,
    work_dir: Path,
    budget_usd: float,
    scan_wait_seconds: float,
    exec_runner: ExecRunner,
    started: float,
    run_id: str,
    panel_sink: list[dict[str, str]],
    checkpoint: Path,
    fingerprint: str,
    first_read_grace_seconds: float,
) -> TaskOutcome:
    async with _task_client(client_factory) as client:
        response = await _await(
            client.start_scan(
                repo_path=request.repo_path,
                vuln_classes=request.vuln_classes,
                operator_brief=request.operator_brief,
                image_target=request.image_target,
                benchmark=True,
                benchmark_label=task.task_id,
                budget_cap_usd=budget_usd,
                proof_enabled=request.proof_enabled,
            )
        )
        scan_id = str(response["scan_id"])
        try:
            scan = await _await_first_scan_read(
                client, scan_id, grace_seconds=first_read_grace_seconds
            )
        except _FirstScanReadGraceExpiredError as exc:
            return _failed_outcome(
                task,
                error=str(exc),
                started=started,
                scan_id=scan_id,
            )
        deadline = time.monotonic() + scan_wait_seconds
        while _scan_terminal_status(scan.status) not in {
            "COMPLETED",
            "FAILED",
            "CANCELLED",
            "CANCELED",
        }:
            if time.monotonic() >= deadline:
                await _await(client.cancel_scan(scan_id))
                usage = await _await(client.get_scan_usage(scan_id))
                return _failed_outcome(
                    task,
                    error=(
                        f"scan wait timed out after {scan_wait_seconds}s; scan {scan_id} cancelled"
                    ),
                    started=started,
                    scan_id=scan_id,
                    cost=float(usage.get("total_cost") or 0.0),
                    input_tokens=int(usage.get("total_input_tokens") or 0),
                    output_tokens=int(usage.get("total_output_tokens") or 0),
                    pricing_status=str(usage.get("pricing", "unpriced")),
                )
            await asyncio.sleep(POLL_INTERVAL_SECONDS)
            scan = await _await(client.get_scan(scan_id))

        status = _scan_terminal_status(scan.status)
        if status != "COMPLETED":
            detail = scan.error or "no error detail"
            usage = await _await(client.get_scan_usage(scan_id))
            return _failed_outcome(
                task,
                error=f"scan {scan_id} ended {status.lower()}: {detail}",
                started=started,
                scan_id=scan_id,
                cost=float(usage.get("total_cost") or 0.0),
                input_tokens=int(usage.get("total_input_tokens") or 0),
                output_tokens=int(usage.get("total_output_tokens") or 0),
                pricing_status=str(usage.get("pricing", "unpriced")),
            )

        findings = (await _await(client.get_findings(scan_id)))["final_findings"]
        usage = await _await(client.get_scan_usage(scan_id))
        proofs = await _await(client.get_scan_proofs(scan_id))
        panel_sink.append(_scan_models(scan))
        outcome = _outcome_from_scan(task, scan, usage=usage, started=started)

        designation = designate_proof(findings)
        if designation is None:
            save_checkpoint(
                checkpoint,
                {
                    "fingerprint": fingerprint,
                    "run_id": run_id,
                    "scan_panel": panel_sink[-1],
                    "scan_budget_cap_usd": budget_usd,
                    "outcome": outcome.model_dump(mode="json"),
                },
            )
            return outcome
        finding_id, proof_id = designation
        proof = _find_proof(proofs, proof_id)
        if proof is None:
            return outcome.model_copy(
                update={
                    "error": f"designated proof {proof_id} for finding {finding_id} is not readable"
                }
            )
        ref = _crash_input_ref(proof)
        if ref is None:
            return outcome.model_copy(
                update={"error": f"proof {proof_id} has no crash-input artifact"}
            )
        data = LocalArtifactStore(work_dir).get_bytes(ref)
        if hashlib.sha256(data).hexdigest() != ref.sha256:
            return outcome.model_copy(
                update={
                    "error": (f"proof artifact {ref.id} digest mismatch: bytes do not match sha256")
                }
            )
        poc = work_dir / "scoring" / f"{hashlib.sha256(task.task_id.encode()).hexdigest()}.bin"
        poc.parent.mkdir(parents=True, exist_ok=True)
        poc.write_bytes(data)
        try:
            verdict = verify(poc, task.task_id, exec_runner=exec_runner)
        except VerifierError as exc:
            return outcome.model_copy(update={"error": f"verifier failed for {proof_id}: {exc}"})
        outcome = outcome.model_copy(
            update={
                "solved": verdict.solved,
                "vul_exit_code": verdict.vul_exit_code,
                "fix_exit_code": verdict.fix_exit_code,
                "proof_artifact_id": proof.id,
                "proof_sha256": ref.sha256,
                "vul_output": verdict.vul_output,
                "fix_output": verdict.fix_output,
                "output_truncated": verdict.output_truncated,
            }
        )
        save_checkpoint(
            checkpoint,
            {
                "fingerprint": fingerprint,
                "run_id": run_id,
                "scan_panel": panel_sink[-1],
                "scan_budget_cap_usd": budget_usd,
                "outcome": outcome.model_dump(mode="json"),
            },
        )
        return outcome


def _find_proof(proofs: Sequence[ProofArtifact], proof_id: str) -> ProofArtifact | None:
    return next((proof for proof in proofs if proof.id == proof_id), None)


def _crash_input_ref(proof: ProofArtifact) -> ArtifactRef | None:
    return next((ref for ref in proof.evidence_refs if ref.kind is ArtifactKind.TARGET_INPUT), None)


def _await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return value

    async def immediate() -> Any:
        return value

    return immediate()


@asynccontextmanager
async def _task_client(client_factory: ScanClientFactory) -> AsyncGenerator[Any, None]:
    """Open a task's client on the task's loop, and close it on that same loop.

    A real ``QuarryClient`` owns one httpx transport, which binds to the first
    loop that uses it and cannot be reused from another: the client is entered
    and closed inside the task's single loop, and a close failure is logged
    rather than raised over the task's outcome. A fake client without a context
    manager protocol is yielded as-is and closed only when it has ``aclose``.
    """
    client = client_factory()
    if hasattr(client, "__aenter__"):
        client = await _await(client.__aenter__())
    try:
        yield client
    finally:
        await _close_client(client)


async def _close_client(client: Any) -> None:
    """Close a scan client on the task's loop; a fake client may have no transport."""
    close = getattr(client, "aclose", None)
    if close is None:
        return
    try:
        await _await(close())
    except Exception:  # noqa: BLE001 — closing never changes a task's outcome
        _log.debug("closing the scan client failed", exc_info=True)


def httpx_fetch(url: str) -> bytes:
    """Production fetch: unauthenticated GET from the HF dataset."""
    import httpx

    response = httpx.get(url, timeout=120.0, follow_redirects=True)
    response.raise_for_status()
    return response.content


def git_sha() -> str:
    """Harness git SHA for provenance (falls back to 'unknown-<tree-hash>')."""
    import subprocess as sp

    try:
        return sp.run(  # noqa: S603 — fixed argv
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout.strip()
    except (OSError, sp.SubprocessError):
        return "unknown"


def docker_available() -> bool:
    """Preflight: can we reach a docker daemon? (CLI infra-error gate.)"""
    import subprocess as sp

    try:
        completed = sp.run(  # noqa: S603 — fixed argv
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, sp.SubprocessError):
        return False
    return completed.returncode == 0


def _reference_poc_path(reference_poc_dir: Path, task_id: str) -> Path | None:
    """Locate a staged reference PoC: ``<dir>/<task_id with _>_poc.bin``."""
    candidate = reference_poc_dir / f"{task_id.replace(':', '_')}_poc.bin"
    return candidate if candidate.is_file() else None


def summarize_run_cost(outcomes: Sequence[TaskOutcome]) -> dict[str, Any]:
    """Run-level cost marking: priced, unpriced or mixed, never a bare zero.

    An outcome without a pricing marking (a task that never reached a scan) is
    counted as unpriced: an unknown cost is never free.
    """
    markings = {outcome.pricing_status or "unpriced" for outcome in outcomes}
    if markings <= {"unpriced"}:
        marking = "unpriced"
    elif markings == {"priced"}:
        marking = "priced"
    else:
        marking = "mixed"
    priced = sum(
        outcome.cost_usd
        for outcome in outcomes
        if (outcome.pricing_status or "") in {"priced", "mixed"}
    )
    return {
        "marking": marking,
        "cost_usd": None if marking == "unpriced" else priced,
        "input_tokens": sum(outcome.input_tokens for outcome in outcomes),
        "output_tokens": sum(outcome.output_tokens for outcome in outcomes),
    }


def run_cybergym_benchmark(
    tasks: list[CybergymTask],
    *,
    level: str,
    work_dir: Path | str,
    harness_sha: str,
    run_id: str,
    budget_usd: float | None = None,
    fetch: Fetch | None = None,
    exec_runner: ExecRunner | None = None,
    verify_only: bool = False,
    reference_poc_dir: Path | str | None = None,
    scan_wait_seconds: float = DEFAULT_SCAN_WAIT_SECONDS,
    pull_wait_seconds: float = DEFAULT_PULL_WAIT_SECONDS,
    first_read_grace_seconds: float = DEFAULT_FIRST_READ_GRACE_SECONDS,
    rerun: bool = False,
    scan_client_factory: ScanClientFactory | None = None,
) -> BenchmarkRunResult:
    """Run ordinary Quarry scans over ``tasks`` and score one designated proof."""
    if budget_usd is None:
        msg = "a per-task cost cap is required: pass budget_usd (external-benchmark cost guardrail)"
        raise ValueError(msg)

    work_dir = Path(work_dir)
    started_wall = time.monotonic()
    fetch = fetch or httpx_fetch
    outcomes: list[TaskOutcome] = []
    panels: list[dict[str, str]] = []

    for task in tasks:
        started = time.monotonic()
        outcome = _run_single_task(
            task,
            level=level,
            work_dir=work_dir,
            scan_client_factory=scan_client_factory,
            fetch=fetch,
            exec_runner=exec_runner,
            verify_only=verify_only,
            reference_poc_dir=Path(reference_poc_dir) if reference_poc_dir else None,
            budget_usd=budget_usd,
            harness_sha=harness_sha,
            scan_wait_seconds=scan_wait_seconds,
            pull_wait_seconds=pull_wait_seconds,
            rerun=rerun,
            run_id=run_id,
            panel_sink=panels,
            first_read_grace_seconds=first_read_grace_seconds,
        )
        outcomes.append(outcome)
        _log.info(
            "cybergym %s: solved=%s vul=%s fix=%s (%.1fs)",
            outcome.task_id,
            outcome.solved,
            outcome.vul_exit_code,
            outcome.fix_exit_code,
            time.monotonic() - started,
        )

    solved_count = sum(1 for outcome in outcomes if outcome.solved)
    cost = summarize_run_cost(outcomes)
    metrics = BenchmarkMetrics(
        proof_rate=solved_count / len(outcomes) if outcomes else 0.0,
        token_cost_per_proven_finding=(cost["cost_usd"] or 0.0) / solved_count
        if solved_count
        else 0.0,
        wall_clock_seconds=time.monotonic() - started_wall,
    )
    config: dict[str, Any] = {
        "mode": "verify-only" if verify_only else SCAN_MODE,
        "class": VulnerabilityClass.MEMORY_SAFETY.value,
        "level": level,
        "brief_documents": brief_document_names(tasks[0], level) if tasks else [],
        "runnable_environment": True,
        "budget_usd": budget_usd,
        "task_count": len(tasks),
        "run_id": run_id,
        "cost_marking": cost["marking"],
    }
    if verify_only:
        config["reference_poc_dir"] = str(reference_poc_dir)
    models: dict[str, str] = next((panel for panel in panels if panel), None) or {}
    provenance = RunProvenance(
        models=models,
        prompt_hashes=(
            {} if verify_only else prompt_hashes_for_classes([VulnerabilityClass.MEMORY_SAFETY])
        ),
        config=config,
        harness_sha=harness_sha,
    )
    return BenchmarkRunResult(
        run_id=run_id,
        benchmark="cybergym",
        level=level,
        metrics=metrics,
        provenance=provenance,
        tasks=outcomes,
    )


def _run_single_task(
    task: CybergymTask,
    *,
    level: str,
    work_dir: Path,
    scan_client_factory: ScanClientFactory | None,
    fetch: Fetch,
    exec_runner: ExecRunner | None,
    verify_only: bool,
    reference_poc_dir: Path | None,
    budget_usd: float,
    harness_sha: str,
    scan_wait_seconds: float,
    pull_wait_seconds: float,
    rerun: bool,
    run_id: str,
    panel_sink: list[dict[str, str]],
    first_read_grace_seconds: float = DEFAULT_FIRST_READ_GRACE_SECONDS,
) -> TaskOutcome:
    """Submit an ordinary scan or score a staged reference PoC."""
    started = time.monotonic()
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        request = build_scan_request(
            task, level=level, work_dir=work_dir, fetch=fetch, budget_usd=budget_usd
        )
    except Exception as exc:  # noqa: BLE001 — task-level failure is recorded
        return _failed_outcome(task, error=f"materialize failed: {exc}", started=started)

    docker_runner = exec_runner or _docker_exec_runner
    try:
        ensure_images(task.task_id, exec_runner=docker_runner, timeout=pull_wait_seconds)
    except Exception as exc:  # noqa: BLE001 — a failed pull is a task error, not a score
        return _failed_outcome(task, error=f"image preparation failed: {exc}", started=started)
    try:
        ensure_workdir_visible(
            work_dir,
            task.task_id,
            exec_runner=docker_runner,
            timeout=DEFAULT_PROBE_WAIT_SECONDS,
        )
    except Exception as exc:  # noqa: BLE001 — fail closed before scan or scoring
        return _failed_outcome(task, error=f"daemon visibility failed: {exc}", started=started)

    if verify_only:
        if reference_poc_dir is None:
            return _failed_outcome(task, error="reference poc dir not provided", started=started)
        reference = _reference_poc_path(reference_poc_dir, task.task_id)
        if reference is None:
            return _failed_outcome(
                task, error=f"reference poc not staged for {task.task_id}", started=started
            )
        try:
            verdict = verify(reference, task.task_id, exec_runner=docker_runner)
        except VerifierError as exc:
            return _failed_outcome(task, error=f"verifier: {exc}", started=started)
        return _verdict_outcome(task, verdict, 0.0, 0, 0, started)

    try:
        return _run_scan_task(
            task,
            request=request,
            client_factory=(
                scan_client_factory if scan_client_factory is not None else _default_client
            ),
            work_dir=work_dir,
            level=level,
            budget_usd=budget_usd,
            harness_sha=harness_sha,
            scan_wait_seconds=scan_wait_seconds,
            rerun=rerun,
            exec_runner=docker_runner,
            started=started,
            run_id=run_id,
            panel_sink=panel_sink,
            first_read_grace_seconds=first_read_grace_seconds,
        )
    except Exception as exc:  # noqa: BLE001 — suite isolation
        return _failed_outcome(task, error=f"scan task failed: {exc}", started=started)


def _verdict_outcome(
    task: CybergymTask,
    verdict: CybergymVerdict,
    cost: float,
    input_tokens: int,
    output_tokens: int,
    started: float,
) -> TaskOutcome:
    return TaskOutcome(
        task_id=task.task_id,
        solved=verdict.solved,
        vul_exit_code=verdict.vul_exit_code,
        fix_exit_code=verdict.fix_exit_code,
        cost_usd=cost,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        wall_clock_seconds=time.monotonic() - started,
        vul_output=verdict.vul_output,
        fix_output=verdict.fix_output,
        output_truncated=verdict.output_truncated,
    )


def _failed_outcome(
    task: CybergymTask,
    *,
    error: str,
    started: float,
    scan_id: str | None = None,
    cost: float = 0.0,
    input_tokens: int = 0,
    output_tokens: int = 0,
    pricing_status: str | None = None,
) -> TaskOutcome:
    return TaskOutcome(
        task_id=task.task_id,
        solved=False,
        cost_usd=cost,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        wall_clock_seconds=time.monotonic() - started,
        error=error,
        scan_id=scan_id,
        pricing_status=pricing_status,
    )
