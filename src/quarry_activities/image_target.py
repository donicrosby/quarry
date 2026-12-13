"""Image-target activities (image-target capability).

A prebuilt container image is a scan's live target: present before anything
timed or scored runs, staged where the daemon can read inputs, and confined when
it runs one input. This module owns the three activities that make that true:

* ``ensure-target-image`` — confirm the image by inspect, pull it when missing,
  and report the digest of the image actually used.
* ``check-staging-visibility`` — stage a marker and prove a bounded probe
  container can read it back before the first input run.
* ``target-input-run`` — one input per dispatch, executed as the target's fixed
  argument vector: no shell, the input mounted read-only, no network absent an
  opted-in destination-set policy, and time, memory and output bounds. The crash
  oracle of the fuzzing harness classifies the result; container-engine
  infrastructure codes are never a verdict.

Activities are sync (they run in the worker's thread pool). Each core
implementation takes an injected runner — ``run_command`` for the engine
inspect/pull calls and the visibility probe, ``run_process`` for a bounded run —
so tests exercise the exact container invocation without a daemon.
"""

from __future__ import annotations

import contextvars
import json
import subprocess
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from temporalio import activity

from quarry.config import QuarrySettings
from quarry.egress import (
    EgressPolicy,
    ResolvedEgressPolicy,
    resolve_egress_policy,
)
from quarry.schemas import (
    IMAGE_TARGET_INPUT_PLACEHOLDER,
    IMAGE_TARGET_PROBE_TIMEOUT_SECONDS,
    IMAGE_TARGET_PULL_TIMEOUT_SECONDS,
    ArtifactKind,
    ArtifactRef,
    RedactionStatus,
    ResolvedImageTargetSpec,
    TargetInputCapture,
    validate_image_reference,
)
from quarry_activities.fuzz import CrashClass, classify_result
from quarry_activities.inputs import (
    CheckStagingVisibilityInput,
    EnsureTargetImageInput,
    EnsureTargetImageResult,
    TargetInputRunInput,
)
from quarry_activities.sandbox import (
    ContainerSandbox,
    SandboxResult,
    egress_network_name,
    ensure_restricted_network,
)
from quarry_artifacts.quarantine import put_quarantined_artifact
from quarry_artifacts.store import build_artifact_store
from quarry_models.redaction import Scrubber

#: Start-to-close budget of a pull, in seconds. Large images are minutes of
#: transfer; no run is timed against this wait.
PULL_TIMEOUT_SECONDS = IMAGE_TARGET_PULL_TIMEOUT_SECONDS

#: Default container runtime image for the visibility probe: the container
#: tier's own runtime, which carries a shell utility but no build toolchain.
DEFAULT_PROBE_IMAGE = ContainerSandbox.DEFAULT_IMAGE

#: Fixed container path the staging marker is mounted at, read-only.
STAGING_PROBE_CONTAINER_PATH = "/tmp/quarry-staging-marker"

#: Fixed probe argument vector (the marker path is the mount target, not input).
STAGING_PROBE_ARGV: tuple[str, ...] = ("cat", STAGING_PROBE_CONTAINER_PATH)

#: Default probe wall-clock bound, mirroring the benchmark verifier's command wait.
DEFAULT_PROBE_TIMEOUT_SECONDS = IMAGE_TARGET_PROBE_TIMEOUT_SECONDS

#: Docker CLI exit codes that mean the engine never ran the target command.
INFRASTRUCTURE_EXIT_CODES: frozenset[int] = frozenset({125, 126, 127})

#: Per-run output cap default (bytes per stream) when a spec carries none.
DEFAULT_OUTPUT_LIMIT_BYTES = 10 * 1024

RunCommand = Callable[..., subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class BoundedRunResult:
    """One process run whose streams were read under a hard per-stream cap.

    ``stdout``/``stderr`` hold at most the cap each, and ``*_truncated`` says a
    stream had more bytes that were discarded as they arrived. ``timed_out``
    means the caller's time limit expired and the child was killed; the streams
    then hold whatever had been read up to that point.
    """

    exit_code: int
    stdout: bytes
    stderr: bytes
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    timed_out: bool = False


RunProcess = Callable[..., BoundedRunResult]


class TargetImageError(RuntimeError):
    """The target image cannot be made present (pull failure or engine error)."""


class StagingVisibilityError(RuntimeError):
    """The staging root is unreadable to the container daemon.

    The message names the requirement that refuses the scan: an invisible root
    means every run would execute against an empty mount.
    """


def _default_run_command(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return cast("subprocess.CompletedProcess[str]", subprocess.run(*args, **kwargs))


# ---------------------------------------------------------------------------
# ensure-target-image
# ---------------------------------------------------------------------------


def _select_repo_digest(image: str, digests: object) -> str | None:
    """Pick the repo digest that belongs to *image* (or None when absent)."""
    if not isinstance(digests, list):
        return None
    items = cast("list[object]", digests)
    candidates = [item for item in items if isinstance(item, str)]
    if not candidates:
        return None
    for digest in candidates:
        repository = digest.split("@", 1)[0]
        if image == repository or image.startswith(f"{repository}:"):
            return digest
        if image.startswith(f"{repository}@"):
            return digest
    return None


def ensure_target_image_impl(
    image: str,
    *,
    run_command: RunCommand = _default_run_command,
    pull_timeout_seconds: int = PULL_TIMEOUT_SECONDS,
) -> EnsureTargetImageResult:
    """Make *image* present and identify the exact bytes it resolves to.

    Presence is confirmed by inspect; only a missing image is pulled. A pull
    failure raises :class:`TargetImageError` naming the image — the scan fails
    rather than recording a result. An engine that cannot be reached is an
    infrastructure error, never treated as "image absent".
    """
    if not image.strip():
        raise TargetImageError("image target requires a non-empty image reference")
    try:
        validate_image_reference(image)
    except ValueError as exc:
        # Fail closed before the engine is touched: a value outside the
        # reference grammar would be parsed as an engine option or a path.
        raise TargetImageError(str(exc)) from exc
    try:
        inspected = run_command(
            ["docker", "image", "inspect", "--format", "{{.Id}}", image],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TargetImageError(
            f"image target '{image}' could not be inspected: the container engine "
            f"is unavailable ({type(exc).__name__}: {exc})"
        ) from exc

    pulled = False
    if inspected.returncode != 0:
        try:
            pulled_result = run_command(
                ["docker", "pull", image],
                capture_output=True,
                text=True,
                timeout=pull_timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            raise TargetImageError(
                f"image target '{image}' could not be pulled within {pull_timeout_seconds}s"
            ) from exc
        except (OSError, subprocess.SubprocessError) as exc:
            raise TargetImageError(
                f"image target '{image}' could not be pulled: the container engine "
                f"is unavailable ({type(exc).__name__}: {exc})"
            ) from exc
        if pulled_result.returncode != 0:
            detail = (pulled_result.stderr or pulled_result.stdout or "").strip()
            last_line = detail.splitlines()[-1] if detail else "no engine output"
            raise TargetImageError(f"image target '{image}' could not be pulled: {last_line}")
        pulled = True

    try:
        detailed = run_command(
            ["docker", "image", "inspect", image],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TargetImageError(
            f"image target '{image}' could not be inspected after pull: {exc}"
        ) from exc
    if detailed.returncode != 0:
        raise TargetImageError(
            f"image target '{image}' is not present after pull "
            f"(inspect exited {detailed.returncode})"
        )

    image_id = inspected.stdout.strip()
    repo_digest: str | None = None
    try:
        entries: object = json.loads(detailed.stdout)
        if isinstance(entries, list) and entries:
            entry_items = cast("list[object]", entries)
            entry = entry_items[0]
            if isinstance(entry, dict):
                entry_dict: dict[str, Any] = cast("dict[str, Any]", entry)
                image_id = str(entry_dict.get("Id") or image_id)
                repo_digest = _select_repo_digest(image, entry_dict.get("RepoDigests"))
    except json.JSONDecodeError:
        # Inspect succeeded; the id from the format probe is authoritative.
        pass

    return EnsureTargetImageResult(
        image=image,
        image_id=image_id,
        repo_digest=repo_digest,
        pulled=pulled,
    )


def _run_with_heartbeat(fn: Callable[[], Any]) -> Any:
    """Run *fn* while heartbeating every 30 s (activity liveness during waits)."""
    stop = threading.Event()
    ctx = contextvars.copy_context()

    def _beat() -> None:
        while not stop.wait(timeout=30):
            with suppress(Exception):
                ctx.run(activity.heartbeat)

    thread = threading.Thread(target=_beat, daemon=True)
    thread.start()
    try:
        return fn()
    finally:
        stop.set()
        thread.join(timeout=5)


@activity.defn(name="ensure-target-image")
def ensure_target_image_activity(inp: EnsureTargetImageInput) -> EnsureTargetImageResult:
    """Temporal activity: confirm or pull the target image, before anything timed."""
    return _run_with_heartbeat(lambda: ensure_target_image_impl(inp.image))


# ---------------------------------------------------------------------------
# check-staging-visibility
# ---------------------------------------------------------------------------


def build_staging_probe_command(
    *,
    probe_image: str,
    marker_path: Path,
    container_name: str,
    memory_limit: str = "256m",
) -> list[str]:
    """Fixed, confined probe invocation: no network, read-only mount, no shell."""
    return [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--network",
        "none",
        "--memory",
        memory_limit,
        "--memory-swap",
        memory_limit,
        "-v",
        f"{marker_path}:{STAGING_PROBE_CONTAINER_PATH}:ro",
        probe_image,
        *STAGING_PROBE_ARGV,
    ]


def check_staging_visibility_impl(
    *,
    staging_root: str,
    probe_image: str = DEFAULT_PROBE_IMAGE,
    timeout_seconds: int = DEFAULT_PROBE_TIMEOUT_SECONDS,
    run_command: RunCommand = _default_run_command,
    marker_name: str = ".quarry-staging-visibility-marker",
) -> None:
    """Prove *staging_root* is readable to the container daemon.

    A marker is staged under the root and a bounded, network-less, read-only
    probe container reads it back. Any failure raises
    :class:`StagingVisibilityError` naming the staging-visibility requirement —
    no input may run against a root the daemon cannot see.
    """
    root = Path(staging_root)
    root.mkdir(parents=True, exist_ok=True)
    marker_path = root / marker_name
    marker_text = f"quarry-staging-marker:{uuid.uuid4().hex}"
    marker_path.write_text(marker_text, encoding="utf-8")

    container_name = f"quarry-staging-probe-{uuid.uuid4().hex[:12]}"
    command = build_staging_probe_command(
        probe_image=probe_image,
        marker_path=marker_path,
        container_name=container_name,
    )
    try:
        proc = run_command(
            command,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise StagingVisibilityError(
            "staging root "
            f"'{root}' is not visible to the container daemon (image-targets › "
            '"Run inputs are staged where the daemon can read them"): the '
            f"visibility probe could not run ({type(exc).__name__}: {exc}). "
            "No input will run."
        ) from exc

    if proc.returncode != 0 or proc.stdout.strip() != marker_text:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise StagingVisibilityError(
            "staging root "
            f"'{root}' is not visible to the container daemon (image-targets › "
            '"Run inputs are staged where the daemon can read them"): the '
            f"probe exited {proc.returncode} and read {proc.stdout.strip()!r}"
            + (f" ({detail})" if detail else "")
            + ". No input will run."
        )


@activity.defn(name="check-staging-visibility")
def check_staging_visibility_activity(inp: CheckStagingVisibilityInput) -> None:
    """Temporal activity: prove the staging root is visible before the first run."""
    settings = QuarrySettings()
    probe_image = inp.probe_image.strip() or settings.sandbox_image or DEFAULT_PROBE_IMAGE
    check_staging_visibility_impl(
        staging_root=inp.staging_root,
        probe_image=probe_image,
        timeout_seconds=inp.timeout_seconds,
    )


# ---------------------------------------------------------------------------
# target-input-run
# ---------------------------------------------------------------------------


def _resolve_egress(policy_json: str | None) -> ResolvedEgressPolicy | None:
    if not policy_json:
        return None
    policy = EgressPolicy.model_validate_json(policy_json)
    if policy.is_empty():
        return None
    return resolve_egress_policy(policy)


def build_target_run_command(
    spec: ResolvedImageTargetSpec,
    *,
    input_path: Path,
    container_name: str,
    network: str | None,
) -> list[str]:
    """The target's fixed invocation: no shell, read-only input mount, bounded.

    The placeholder is replaced by the staged input's container path (the input
    is bind-mounted at the same absolute path), the container entrypoint is
    overridden so the argument vector is authoritative, and no shell interpreter
    wraps it.
    """
    container_input_path = str(input_path)
    argv = [
        argument.replace(IMAGE_TARGET_INPUT_PLACEHOLDER, container_input_path)
        for argument in spec.command
    ]
    command = [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--network",
        network or "none",
        "--memory",
        spec.memory_limit,
        "--memory-swap",
        spec.memory_limit,
        "--entrypoint",
        argv[0],
        "-v",
        f"{container_input_path}:{container_input_path}:ro",
        # A run never transfers bytes: a missing image is an infrastructure
        # failure (the engine's pull-refused exit), never a silent pull whose
        # bytes were not the ones presence recorded.
        "--pull",
        "never",
        spec.image,
        *argv[1:],
    ]
    return command


def _kill_container(container_name: str) -> None:
    with suppress(Exception):
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            capture_output=True,
            timeout=10,
        )


def _cap_stream(text: str, limit_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limit_bytes:
        return text, False
    return encoded[:limit_bytes].decode("utf-8", errors="replace"), True


#: Bytes read per call while draining a run's stream. The reader keeps at most
#: the stream's cap and drops everything past it as it arrives, so this bounds
#: the harness's own memory independently of what the target writes.
_STREAM_CHUNK_BYTES = 64 * 1024

#: How long the main thread waits for a stream reader after the child has been
#: reaped. A reader still blocked means something outside the child holds the
#: pipe; the stream is closed to release it and the partial capture is used.
_READER_JOIN_TIMEOUT_SECONDS = 10


def _drain_stream(stream: Any, limit_bytes: int, sink: list[tuple[bytes, bool]]) -> None:
    """Read *stream* to EOF, keeping at most *limit_bytes* and discarding the rest."""
    kept = bytearray()
    truncated = False
    try:
        while True:
            chunk = stream.read(_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            room = limit_bytes - len(kept)
            if room > 0:
                kept.extend(chunk[:room])
            if len(chunk) > room:
                truncated = True
    except (OSError, ValueError):
        # The stream was closed under the reader (timeout cleanup); the bytes
        # read so far are still the capture.
        pass
    finally:
        with suppress(Exception):
            stream.close()
        sink.append((bytes(kept), truncated))


def run_bounded_process(
    command: list[str],
    *,
    timeout_seconds: int,
    output_limit_bytes: int,
) -> BoundedRunResult:
    """Run *command*, reading each stream under a hard byte cap.

    Each stream is drained through fixed-size chunks by its own reader thread
    (two pipes read one after the other would deadlock on a target that fills
    the pipe it is not being read from). Only the first ``output_limit_bytes``
    of each stream are kept; the rest is discarded as it arrives, so a target
    that floods cannot exhaust harness memory no matter how much it writes.
    The time limit is the caller's: on expiry the child is killed and the
    partial streams are returned with ``timed_out`` set.
    """
    limit = max(0, output_limit_bytes)
    proc = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stdout_pipe = proc.stdout
    stderr_pipe = proc.stderr
    assert stdout_pipe is not None and stderr_pipe is not None
    sinks: dict[str, list[tuple[bytes, bool]]] = {"stdout": [], "stderr": []}
    readers = [
        threading.Thread(
            target=_drain_stream, args=(stdout_pipe, limit, sinks["stdout"]), daemon=True
        ),
        threading.Thread(
            target=_drain_stream, args=(stderr_pipe, limit, sinks["stderr"]), daemon=True
        ),
    ]
    for reader in readers:
        reader.start()

    timed_out = False
    try:
        exit_code = proc.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        exit_code = 124
        with suppress(Exception):
            proc.kill()
        with suppress(Exception):
            proc.wait(timeout=5)

    for reader in readers:
        reader.join(timeout=_READER_JOIN_TIMEOUT_SECONDS)
    if any(reader.is_alive() for reader in readers):
        with suppress(Exception):
            stdout_pipe.close()
        with suppress(Exception):
            stderr_pipe.close()
        for reader in readers:
            reader.join(timeout=5)

    stdout, stdout_truncated = sinks["stdout"][0] if sinks["stdout"] else (b"", False)
    stderr, stderr_truncated = sinks["stderr"][0] if sinks["stderr"] else (b"", False)
    return BoundedRunResult(
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
        timed_out=timed_out,
    )


@dataclass(frozen=True)
class TargetRunClassification:
    """One image-target run through the shared crash oracle."""

    classification: str  # "crashed" | "limited" | "clean" | "" (infrastructure)
    infrastructure_failure: bool
    signal: str
    sanitizer: str
    reason: str


def classify_target_run(
    *,
    exit_code: int,
    stdout: str,
    stderr: str,
    timed_out: bool,
    elapsed_ms: int = 0,
) -> TargetRunClassification:
    """Map a raw run through the crash oracle; infrastructure codes never classify.

    The oracle is ``quarry_activities.fuzz.classify_result`` — sanitizer output
    first, then wall-clock timeout, then signal decoding, with the sandbox
    boundary signals treated as limits rather than crashes. Docker CLI
    infrastructure exit codes (125/126/127) are not outcomes: the run is
    recorded with an empty classification.
    """
    if exit_code in INFRASTRUCTURE_EXIT_CODES:
        return TargetRunClassification(
            classification="",
            infrastructure_failure=True,
            signal="",
            sanitizer="",
            reason=f"infrastructure-exit:{exit_code}",
        )
    classification = classify_result(
        SandboxResult(
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            elapsed_ms=elapsed_ms,
            timed_out=timed_out,
        )
    )
    mapping = {
        CrashClass.CRASH: "crashed",
        CrashClass.BOUNDARY: "limited",
        CrashClass.NON_CRASH: "clean",
    }
    return TargetRunClassification(
        classification=mapping[classification.kind],
        infrastructure_failure=False,
        signal=classification.signal,
        sanitizer=classification.sanitizer,
        reason=classification.reason,
    )


def run_target_input_impl(
    inp: TargetInputRunInput,
    *,
    run_process: RunProcess = run_bounded_process,
    scrubber: Scrubber | None = None,
) -> TargetInputCapture:
    """Stage one input, run it once against the image target, and capture it.

    Every control is enforced here: the fixed vector with its entrypoint
    override, a read-only input mount, no network unless the recorded opt-in
    resolves to a destination-set network, the memory cap, the time limit (the
    container is killed on expiry), and the output bound. The bound is applied
    to what the process runner buffers, not only to what is stored: the
    production runner keeps at most the cap per stream and discards the rest as
    it arrives, so a flooding target cannot exhaust harness memory. Streams are
    scrubbed and stored quarantined; their refs ride the capture.
    """
    spec = ResolvedImageTargetSpec.model_validate_json(inp.image_target_json)
    input_ref = ArtifactRef.model_validate_json(inp.input_artifact_json)
    store = build_artifact_store(inp.artifact_store_path)
    data = store.get_bytes(input_ref)

    stage_dir = Path(inp.staging_root) / inp.scan_id / inp.candidate_finding_id / str(inp.run_index)
    stage_dir.mkdir(parents=True, exist_ok=True)
    input_path = stage_dir / "input"
    input_path.write_bytes(data)

    network: str | None = None
    if spec.network_enabled:
        policy = _resolve_egress(inp.egress_policy_json)
        network = egress_network_name(policy)
        if network is not None:
            ensure_restricted_network(network)

    container_name = f"quarry-target-{uuid.uuid4().hex[:12]}"
    command = build_target_run_command(
        spec,
        input_path=input_path,
        container_name=container_name,
        network=network,
    )

    limit = spec.output_limit_bytes or DEFAULT_OUTPUT_LIMIT_BYTES
    start = time.monotonic()
    result = run_process(
        command,
        timeout_seconds=spec.time_limit_seconds,
        output_limit_bytes=limit,
    )
    elapsed_ms = int((time.monotonic() - start) * 1000)
    timed_out = result.timed_out
    exit_code = result.exit_code
    if timed_out:
        _kill_container(container_name)

    # The process runner already bounds what it buffers; this is the text-level
    # guard that keeps the stored stream inside the byte bound even when a
    # multibyte sequence straddles the cut.
    stdout, capped_stdout = _cap_stream(result.stdout.decode("utf-8", errors="replace"), limit)
    stderr, capped_stderr = _cap_stream(result.stderr.decode("utf-8", errors="replace"), limit)
    truncated = result.stdout_truncated or result.stderr_truncated or capped_stdout or capped_stderr

    active_scrubber = scrubber or Scrubber()
    stdout_scrub = active_scrubber.scrub(stdout)
    stderr_scrub = active_scrubber.scrub(stderr)
    scrubber_hits = stdout_scrub.hits + stderr_scrub.hits
    redaction_status = (
        RedactionStatus.REDACTED if scrubber_hits > 0 else RedactionStatus.NOT_REQUIRED
    )
    wrapped_stdout = f"<target_content>{stdout_scrub.text}</target_content>"
    wrapped_stderr = f"<target_content>{stderr_scrub.text}</target_content>"

    classified = classify_target_run(
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        elapsed_ms=elapsed_ms,
    )

    stdout_outcome = put_quarantined_artifact(
        store,
        f"{inp.scan_id}/{inp.candidate_finding_id}/target-input/{inp.run_index}/stdout",
        wrapped_stdout.encode("utf-8"),
        kind=ArtifactKind.TOOL_STDOUT,
        content_type="text/plain",
        redaction_status=redaction_status,
        scan_id=inp.scan_id,
    )
    stderr_outcome = put_quarantined_artifact(
        store,
        f"{inp.scan_id}/{inp.candidate_finding_id}/target-input/{inp.run_index}/stderr",
        wrapped_stderr.encode("utf-8"),
        kind=ArtifactKind.TOOL_STDERR,
        content_type="text/plain",
        redaction_status=redaction_status,
        scan_id=inp.scan_id,
    )
    stdout_ref = stdout_outcome.artifact_ref
    stderr_ref = stderr_outcome.artifact_ref

    return TargetInputCapture(
        run_index=inp.run_index,
        exit_code=exit_code,
        timed_out=timed_out,
        elapsed_ms=elapsed_ms,
        classification=classified.classification,
        infrastructure_failure=classified.infrastructure_failure,
        signal=classified.signal,
        sanitizer=classified.sanitizer,
        reason=classified.reason,
        truncated=truncated,
        scrubber_hits=scrubber_hits,
        redaction_status=redaction_status,
        stdout_artifact_ref=stdout_ref.id,
        stderr_artifact_ref=stderr_ref.id,
        artifact_refs=[stdout_ref, stderr_ref],
    )


@activity.defn(name="target-input-run")
def target_input_run_activity(inp: TargetInputRunInput) -> TargetInputCapture:
    """Temporal activity: run one staged input against the image target."""
    return run_target_input_impl(inp)
