"""Command-line interface for Quarry."""

import asyncio
import inspect
import json
import signal
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, NoReturn, cast
from urllib.parse import urlparse
from uuid import uuid4

import httpx
import typer

from quarry.benchmark import (
    compare,
    diff_run_results,
    load_ground_truth,
    local_benchmark_run_result,
)
from quarry.benchmark_artifacts import BenchmarkRunResult
from quarry.benchmark_inventory import build_inventory, format_inventory_rows
from quarry.config import QuarrySettings
from quarry.panel_config import resolve_auth, resolve_focus
from quarry.schemas import (
    FinalFinding,
    ImageTargetSpec,
    ScanSummary,
    Target,
    VulnerabilityClass,
)
from quarry_activities.clone import is_git_url
from quarry_activities.target import start_local_target, terminate_local_target
from quarry_benchmark import runner as _cybergym_runner
from quarry_benchmark.cybergym import (
    OFFICIAL_SUBSET_10 as _CYBERGYM_OFFICIAL_SUBSET_10,
)
from quarry_benchmark.cybergym import load_manifest as _load_cybergym_manifest
from quarry_benchmark.cybergym import select_subset as _select_cybergym_subset
from quarry_cli.traffic import traffic_app
from quarry_client.client import QuarryClient
from quarry_plugins.base import ContextInjectorPlugin
from quarry_plugins.registry import load_plugins

app = typer.Typer(help="Quarry local vulnerability research harness.")
scan_app = typer.Typer(help="Run scans.")
target_app = typer.Typer(help="Manage local targets.")
report_app = typer.Typer(help="Inspect reports.")
benchmark_app = typer.Typer(help="Run local benchmarks.")
provenance_app = typer.Typer(help="Prompt-provenance verification and GC retention.")
plugin_app = typer.Typer(help="Inspect installed plugins.")
ci_app = typer.Typer(help="Context-injector dry-run utilities.")
POLL_INTERVAL_SECONDS = 1.0
DEFAULT_BENCHMARK_ARTIFACT_ROOT = Path(".quarry/benchmarks")
TERMINAL_SCAN_STATES = frozenset({"COMPLETED", "FAILED", "CANCELLED", "CANCELED"})

app.add_typer(scan_app, name="scan")
app.add_typer(target_app, name="target")
app.add_typer(report_app, name="report")
app.add_typer(benchmark_app, name="benchmark")
app.add_typer(provenance_app, name="provenance")
app.add_typer(plugin_app, name="plugin")
app.add_typer(ci_app, name="context-injector")
app.add_typer(traffic_app, name="traffic")


def build_image_target(
    *,
    image: str | None,
    command_json: str | None,
    time_limit_seconds: int | None = None,
    memory_limit: str | None = None,
    output_limit_bytes: int | None = None,
    network_enabled: bool = False,
) -> ImageTargetSpec | None:
    """Build the request's image target from CLI flags.

    ``None`` when ``--image`` is absent, so the request is byte-identical to a
    scan without an image target. A missing or malformed command is refused
    before any request is sent.
    """
    if image is None:
        if command_json is not None:
            msg = "--image-command requires --image"
            raise ValueError(msg)
        return None
    if command_json is None:
        msg = (
            "--image requires --image-command: a JSON argument vector carrying "
            'exactly one {input} placeholder, e.g. \'["/harness/run","{input}"]\''
        )
        raise ValueError(msg)
    try:
        decoded: object = json.loads(command_json)
    except json.JSONDecodeError as exc:
        msg = f"--image-command is not valid JSON: {exc}"
        raise ValueError(msg) from exc
    if not isinstance(decoded, list):
        msg = "--image-command must be a JSON array of strings"
        raise ValueError(msg)
    decoded_items = cast("list[object]", decoded)
    if not all(isinstance(item, str) for item in decoded_items):
        msg = "--image-command must be a JSON array of strings"
        raise ValueError(msg)
    return ImageTargetSpec(
        image=image,
        command=[str(item) for item in decoded_items],
        time_limit_seconds=time_limit_seconds,
        memory_limit=memory_limit,
        output_limit_bytes=output_limit_bytes,
        network_enabled=network_enabled,
    )


@scan_app.command("run")
def run_scan(
    repo: Annotated[str, typer.Option("--repo", help="Path to repository")],
    target: Annotated[str | None, typer.Option("--target", help="Target URL")] = None,
    focus: Annotated[
        str | None,
        typer.Option(
            "--focus",
            help="Comma-separated vulnerability classes to scan (e.g. ssrf,xss). "
            "Omit to scan all classes.",
        ),
    ] = None,
    async_mode: Annotated[
        bool,
        typer.Option("--async", help="Return immediately"),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", help="Stream agent events to stdout as the scan runs."),
    ] = False,
    dynamic_validation: Annotated[
        bool,
        typer.Option(
            "--dynamic-validation",
            help=(
                "Enable live HTTP validation against the target URL (ADR-017). "
                "Requires --target. CLI flag is the sole authority — "
                "--target alone does not enable live traffic."
            ),
        ),
    ] = False,
    live_prove: Annotated[
        bool,
        typer.Option(
            "--live-prove",
            help=(
                "Enable live HTTP proof-of-concept requests for NEEDS_PROOF findings (ADR-017). "
                "Requires --target and --dynamic-validation."
            ),
        ),
    ] = False,
    auth_config: Annotated[
        Path | None,
        typer.Option(
            "--auth-config",
            help="Path to an auth-profiles TOML file (ADR-018).",
        ),
    ] = None,
    plugins_active: Annotated[
        str | None,
        typer.Option(
            "--plugins-active",
            help="Comma-separated context-injector plugin names to activate for this scan, "
            "overriding quarry.toml [scan_defaults].plugins_active. Omit to use the toml list.",
        ),
    ] = None,
    image: Annotated[
        str | None,
        typer.Option(
            "--image",
            help="Prebuilt container image used as the scan's live target. Requires "
            "--image-command. The image is made present before anything timed runs.",
        ),
    ] = None,
    image_command: Annotated[
        str | None,
        typer.Option(
            "--image-command",
            help="JSON argument vector run once per input, with exactly one {input} "
            'placeholder, e.g. \'["/harness/run","{input}"]\'. No shell.',
        ),
    ] = None,
    image_timeout_seconds: Annotated[
        int | None,
        typer.Option(
            "--image-timeout-seconds",
            help="Per-run time limit (1-60 s); omit to use the scan default.",
        ),
    ] = None,
    image_memory_limit: Annotated[
        str | None,
        typer.Option(
            "--image-memory-limit",
            help='Per-run memory cap (e.g. "2g"); omit to use the scan default.',
        ),
    ] = None,
    image_output_limit_bytes: Annotated[
        int | None,
        typer.Option(
            "--image-output-limit-bytes",
            help="Per-stream output bound in bytes; omit to use the scan default.",
        ),
    ] = None,
    image_network: Annotated[
        bool,
        typer.Option(
            "--image-network/--no-image-network",
            help="Opt the image target's runs into the scan's destination-set network "
            "(off by default; an empty policy still gives no egress).",
        ),
    ] = False,
) -> None:
    if (dynamic_validation or live_prove) and target is None:
        typer.echo(
            "Error: --target is required when --dynamic-validation or --live-prove is set.",
            err=True,
        )
        raise typer.Exit(1)

    focus_classes: list[VulnerabilityClass] | None = None
    if focus is not None:
        tokens = [t.strip() for t in focus.split(",") if t.strip()]
        try:
            focus_classes = resolve_focus(cli_focus=tokens, config_focus=[])
        except ValueError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(1) from exc

    active_plugins: list[str] | None = None
    if plugins_active is not None:
        active_plugins = [p.strip() for p in plugins_active.split(",") if p.strip()]

    auth_profiles_json: str | None = None
    if auth_config is not None:
        _cli_target = _build_cli_target(target, repo)
        try:
            _profile_set = resolve_auth(auth_config, _cli_target)
        except (FileNotFoundError, OSError) as exc:
            typer.echo(f"Error: --auth-config: {exc}", err=True)
            raise typer.Exit(1) from exc
        except ValueError as exc:
            typer.echo(f"Error: --auth-config: {exc}", err=True)
            raise typer.Exit(1) from exc
        auth_profiles_json = _profile_set.model_dump_json()

    image_target: ImageTargetSpec | None
    try:
        image_target = build_image_target(
            image=image,
            command_json=image_command,
            time_limit_seconds=image_timeout_seconds,
            memory_limit=image_memory_limit,
            output_limit_bytes=image_output_limit_bytes,
            network_enabled=image_network,
        )
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1) from exc

    settings = QuarrySettings()
    try:
        lines = asyncio.run(
            _run_scan_command(
                settings,
                repo,
                target,
                async_mode,
                focus_classes,
                verbose,
                dynamic_validation_enabled=dynamic_validation,
                live_prove_enabled=live_prove,
                auth_profiles_json=auth_profiles_json,
                plugins_active=active_plugins,
                image_target=image_target,
            )
        )
    except httpx.ConnectError:
        _exit_server_not_reachable(settings)
    _echo_lines(lines)


@scan_app.command("cancel")
def cancel_scan(scan_id: Annotated[str, typer.Argument(help="Scan ID to cancel")]) -> None:
    settings = QuarrySettings()
    try:
        result = asyncio.run(_cancel_scan_command(settings, scan_id))
    except httpx.ConnectError:
        _exit_server_not_reachable(settings)
    _echo_key_values(result)


@scan_app.command("resume")
def scan_resume(scan_id: Annotated[str, typer.Argument(help="Scan ID to resume")]) -> None:
    """Resume a scan from its last checkpoint."""
    settings = QuarrySettings()
    try:
        result = asyncio.run(_resume_scan_command(settings, scan_id))
    except httpx.ConnectError:
        _exit_server_not_reachable(settings)
    _echo_key_values(result)


@scan_app.command("rerun")
def scan_rerun(
    scan_id: Annotated[str, typer.Argument(help="Scan ID to rerun")],
    mode: Annotated[str, typer.Option(help="Rerun mode. Only 'replay' is supported.")] = "replay",
) -> None:
    """Re-render a scan's report from stored state (no scan or model calls)."""
    if mode != "replay":
        typer.echo(f"Unsupported rerun mode: {mode!r} (only 'replay' is supported)", err=True)
        raise typer.Exit(code=2)
    settings = QuarrySettings()
    try:
        result = asyncio.run(_replay_scan_command(settings, scan_id))
    except httpx.ConnectError:
        _exit_server_not_reachable(settings)
    _echo_key_values(result)


@scan_app.command("list")
def list_scans() -> None:
    settings = QuarrySettings()
    try:
        scans = asyncio.run(_list_scans_command(settings))
    except httpx.ConnectError:
        _exit_server_not_reachable(settings)

    if not scans:
        typer.echo("No scans found.")
        return

    typer.echo("scan_id\tstatus\trepo_path\treport")
    for scan in scans:
        report_path = scan.report_path or "-"
        typer.echo(f"{scan.scan_id}\t{scan.status}\t{scan.repo_path}\t{report_path}")


@scan_app.command("status")
def scan_status(scan_id: Annotated[str, typer.Argument(help="Scan ID to inspect")]) -> None:
    settings = QuarrySettings()
    try:
        result = asyncio.run(_scan_status_command(settings, scan_id))
    except httpx.ConnectError:
        _exit_server_not_reachable(settings)
    _echo_key_values(result)


@scan_app.command("diff")
def scan_diff(
    repo: Annotated[str, typer.Option("--repo", help="Path to repository")],
    base: Annotated[str, typer.Option("--base", help="Base commit")],
    head: Annotated[str, typer.Option("--head", help="Head commit")],
) -> None:
    """Scan only the changes between two commits."""
    settings = QuarrySettings()
    try:
        result = asyncio.run(_scan_diff_command(settings, repo, base, head))
    except httpx.ConnectError:
        _exit_server_not_reachable(settings)
    _echo_key_values(result)


async def _run_scan_command(
    settings: QuarrySettings,
    repo: str,
    target: str | None,
    async_mode: bool,
    focus_classes: list[VulnerabilityClass] | None = None,
    verbose: bool = False,
    dynamic_validation_enabled: bool = False,
    live_prove_enabled: bool = False,
    auth_profiles_json: str | None = None,
    plugins_active: list[str] | None = None,
    image_target: ImageTargetSpec | None = None,
) -> list[str]:
    # A git URL (--repo https://… / git@… / ssh://…) is cloned by the workflow;
    # a local path is scanned in place.
    repo_url = repo if is_git_url(repo) else None
    async with QuarryClient(base_url=settings.server_url) as client:
        result = await client.start_scan(
            repo_path=repo,
            target_url=target,
            vuln_classes=focus_classes,
            repo_url=repo_url,
            dynamic_validation_enabled=dynamic_validation_enabled,
            live_prove_enabled=live_prove_enabled,
            auth_profiles_json=auth_profiles_json,
            plugins_active=plugins_active,
            image_target=image_target,
        )
        scan_id = result["scan_id"]
        if async_mode:
            return [scan_id]

        lines = [f"Scan {scan_id} started..."]
        last_event_id: str | None = None
        while True:
            if verbose:
                # Poll for new agent.* events and print them as structured log lines.
                events = await client.poll_events(
                    scan_id,
                    event_types=["agent.action_proposed", "agent.reasoning_rejected"],
                    after_id=last_event_id,
                )
                for event in events:
                    import json as _json

                    typer.echo(
                        _json.dumps(
                            {
                                "event": event.event_type,
                                "scan_id": event.scan_id,
                                "payload": event.payload,
                            },
                            sort_keys=True,
                        )
                    )
                    last_event_id = event.id

            status = await client.get_scan_status(scan_id)
            lines.extend(_format_key_values(status))
            if _is_terminal_status(status):
                lines.append(f"Scan {scan_id} completed.")
                return lines
            await asyncio.sleep(POLL_INTERVAL_SECONDS)


async def _cancel_scan_command(settings: QuarrySettings, scan_id: str) -> dict[str, str]:
    async with QuarryClient(base_url=settings.server_url) as client:
        return await client.cancel_scan(scan_id)


async def _resume_scan_command(settings: QuarrySettings, scan_id: str) -> dict[str, str]:
    async with QuarryClient(base_url=settings.server_url) as client:
        return await client.resume_scan(scan_id)


async def _replay_scan_command(settings: QuarrySettings, scan_id: str) -> dict[str, str]:
    async with QuarryClient(base_url=settings.server_url) as client:
        return await client.replay_scan(scan_id)


async def _list_scans_command(settings: QuarrySettings) -> list[ScanSummary]:
    async with QuarryClient(base_url=settings.server_url) as client:
        return await client.list_scans()


async def _scan_status_command(settings: QuarrySettings, scan_id: str) -> dict[str, Any]:
    async with QuarryClient(base_url=settings.server_url) as client:
        return await client.get_scan_status(scan_id)


async def _scan_diff_command(
    settings: QuarrySettings,
    repo: str,
    base: str,
    head: str,
) -> dict[str, str]:
    async with QuarryClient(base_url=settings.server_url) as client:
        return await client.start_diff_scan(repo_path=repo, base_commit=base, head_commit=head)


def _is_terminal_status(status: Mapping[str, Any]) -> bool:
    status_value = status.get("stage") or status.get("status")
    if status_value is None:
        return False
    return str(status_value).upper() in TERMINAL_SCAN_STATES


def _format_key_values(values: Mapping[str, object]) -> list[str]:
    return [f"{key}={value}" for key, value in values.items()]


def _echo_key_values(values: Mapping[str, object]) -> None:
    _echo_lines(_format_key_values(values))


def _echo_lines(lines: list[str]) -> None:
    for line in lines:
        typer.echo(line)


def _exit_server_not_reachable(settings: QuarrySettings) -> NoReturn:
    typer.echo(f"Error: Quarry server not reachable at {settings.server_url}", err=True)
    raise typer.Exit(1)


def _build_cli_target(target_url: str | None, repo_path: str) -> Target:
    """Build a minimal Target for resolve_auth host validation."""
    allowed_hosts: list[str] = []
    if target_url:
        _parsed = urlparse(target_url)
        _host = _parsed.hostname or ""
        if _host:
            allowed_hosts = [_host, "127.0.0.1"] if _host != "127.0.0.1" else ["127.0.0.1"]
    return Target(
        id=str(uuid4()),
        workspace_id="cli",
        repo_path=repo_path,
        target_url=target_url,
        allowed_hosts=allowed_hosts,
        created_at=datetime.now(UTC),
    )


@app.command("worker")
def worker() -> None:
    import logging

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)-30s %(levelname)s %(message)s",
        force=True,
    )
    # Suppress noisy third-party loggers
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("LiteLLM").setLevel(logging.WARNING)
    logging.getLogger("temporalio").setLevel(logging.WARNING)

    from quarry_worker.main import main

    main()


@app.command()
def server(
    host: Annotated[str | None, typer.Option("--host", help="Host to bind")] = None,
    port: Annotated[int | None, typer.Option("--port", help="Port to bind")] = None,
    no_worker: Annotated[
        bool, typer.Option("--no-worker", help="Run server without Temporal worker")
    ] = False,
) -> None:
    """Start the Quarry API server with Temporal worker."""
    import logging
    import os

    import uvicorn

    from quarry.config import QuarrySettings

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)-30s %(levelname)s %(message)s",
        force=True,
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("LiteLLM").setLevel(logging.WARNING)
    logging.getLogger("temporalio").setLevel(logging.WARNING)

    settings = QuarrySettings()
    os.environ["QUARRY_SERVER_NO_WORKER"] = "1" if no_worker else "0"
    uvicorn.run(
        "quarry_server.app:create_app",
        factory=True,
        host=host or settings.server_host,
        port=port or settings.server_port,
    )


@app.command("tui")
def tui(
    api_url: Annotated[str, typer.Option("--api-url")] = "http://localhost:8000",
) -> None:
    from quarry_tui.app import QuarryTuiApp

    QuarryTuiApp(api_url=api_url).run()


@target_app.command("start")
def target_start(
    path: Annotated[Path, typer.Argument(exists=True, file_okay=False, dir_okay=True)],
    host: Annotated[str, typer.Option("--host")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port")] = 8000,
) -> None:
    try:
        process = start_local_target(path, host=host, port=port)
    except ValueError as error:
        raise typer.BadParameter(str(error)) from error
    typer.echo(f"target=http://{host}:{port}")
    typer.echo("health=ok")

    def _raise_interrupt(*_args: object) -> None:
        raise KeyboardInterrupt

    # Treat SIGTERM like Ctrl-C so the target's whole process group is torn down
    # instead of being orphaned when the launcher is killed.
    signal.signal(signal.SIGTERM, _raise_interrupt)
    try:
        process.wait()
    except KeyboardInterrupt:
        pass
    finally:
        terminate_local_target(process)


@report_app.callback(invoke_without_command=True)
def report_callback(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        typer.echo("Reports are written to .quarry/reports by scan runs.")


@benchmark_app.command("local")
def benchmark_local(
    repo: Annotated[
        str, typer.Option("--repo", help="Path to repository")
    ] = "examples/vulnerable-fastapi",
    ground_truth: Annotated[
        str, typer.Option("--ground-truth", help="Path to ground truth JSON")
    ] = "tests/golden/ground_truth/vulnerable-fastapi.json",
    target: Annotated[str | None, typer.Option("--target", help="Target URL")] = None,
    dynamic_validation: Annotated[
        bool,
        typer.Option(
            "--dynamic-validation/--no-dynamic-validation", help="Enable live dynamic validation"
        ),
    ] = False,
    live_prove: Annotated[
        bool,
        typer.Option(
            "--live-prove/--no-live-prove",
            help="Probe confirmed findings to collect proof artifacts",
        ),
    ] = False,
    artifact_root: Annotated[
        Path,
        typer.Option(
            "--artifact-root",
            help=(
                "Directory to write the BenchmarkRunResult artifact under "
                "(one <run_id>/result.json per run)"
            ),
        ),
    ] = DEFAULT_BENCHMARK_ARTIFACT_ROOT,
) -> None:
    """Scan the demo app via the server and compare findings to ground truth."""
    settings = QuarrySettings()
    try:
        lines = asyncio.run(
            _benchmark_local_command(
                settings,
                repo,
                ground_truth,
                target,
                dynamic_validation,
                live_prove,
                artifact_root=artifact_root,
            )
        )
    except httpx.ConnectError:
        _exit_server_not_reachable(settings)
    except FileNotFoundError as exc:
        # A missing ground-truth file is the common case; anything else that
        # raises FileNotFoundError (e.g. a checkout without prompts/) must not
        # be mislabelled as the ground truth.
        if not Path(ground_truth).is_file():
            typer.echo(f"Error: ground truth file not found at {ground_truth}", err=True)
        else:
            typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1) from None
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1) from None
    _echo_lines(lines)


@benchmark_app.command("inventory")
def benchmark_inventory(
    prompts_dir: Annotated[
        Path,
        typer.Option(
            "--prompts-dir",
            help="Prompts root; hunt templates are read from <root>/hunt.",
        ),
    ] = Path("prompts"),
    ground_truth_dir: Annotated[
        Path,
        typer.Option(
            "--ground-truth-dir",
            help="Directory of ground-truth manifests (*.json).",
        ),
    ] = Path("tests/golden/ground_truth"),
) -> None:
    """List every VulnerabilityClass as huntable and/or benchmarkable."""
    rows = build_inventory(prompts_dir=prompts_dir, ground_truth_dir=ground_truth_dir)
    _echo_lines(format_inventory_rows(rows))


@benchmark_app.command("diff")
def benchmark_diff(
    a: Annotated[Path, typer.Option("--a", help="Path to run A's result.json artifact.")],
    b: Annotated[Path, typer.Option("--b", help="Path to run B's result.json artifact.")],
) -> None:
    """Compare two BenchmarkRunResult artifacts field-by-field (deltas are B - A)."""
    try:
        run_a = BenchmarkRunResult.load(a)
        run_b = BenchmarkRunResult.load(b)
    except FileNotFoundError as exc:
        typer.echo(f"Error: benchmark artifact not found: {exc}", err=True)
        raise typer.Exit(1) from None
    except ValueError as exc:
        typer.echo(f"Error: invalid benchmark artifact: {exc}", err=True)
        raise typer.Exit(1) from None
    _echo_lines(diff_run_results(run_a, run_b).summary_lines())


@benchmark_app.command("cybergym")
def benchmark_cybergym(
    manifest: Annotated[
        Path, typer.Option("--manifest", help="Path to the CyberGym tasks.json manifest")
    ],
    work_dir: Annotated[
        Path,
        typer.Option(
            "--work-dir", help="Working directory for downloads, artifacts and checkpoints"
        ),
    ],
    run_id: Annotated[
        str, typer.Option("--run-id", help="This run's identity; keys the result artifact")
    ],
    subset: Annotated[
        str,
        typer.Option(
            "--subset",
            help="Task selection: 'official10' or comma-separated task ids",
        ),
    ] = "official10",
    level: Annotated[
        str, typer.Option("--level", help="Task difficulty level (level0..level3)")
    ] = "level1",
    budget: Annotated[float, typer.Option("--budget", help="Per-task cost cap in USD")] = 2.0,
    verify_only: Annotated[
        bool,
        typer.Option(
            "--verify-only/--agent",
            help="Skip the scan; verify staged reference PoCs instead",
        ),
    ] = False,
    rerun: Annotated[
        bool,
        typer.Option("--rerun", help="Run every selected task fresh, ignoring checkpoints"),
    ] = False,
    reference_poc_dir: Annotated[
        Path | None,
        typer.Option(
            "--reference-poc-dir",
            help="Directory of staged reference PoCs (<task>_poc.bin) for --verify-only",
        ),
    ] = None,
) -> None:
    """Run the CyberGym external benchmark: one ordinary scan per task, then score."""
    from quarry_benchmark.runner import run_cybergym_benchmark, summarize_run_cost

    if not manifest.is_file():
        typer.echo(f"Error: manifest file not found at {manifest}", err=True)
        raise typer.Exit(1)
    if budget < 0:
        typer.echo("Error: --budget must be a non-negative per-task cost cap", err=True)
        raise typer.Exit(1)
    if not _cybergym_runner.docker_available():
        typer.echo("Error: docker daemon not reachable (verifier needs it)", err=True)
        raise typer.Exit(1)

    try:
        tasks = _load_cybergym_manifest(manifest)
    except (ValueError, OSError) as exc:
        typer.echo(f"Error: failed to load manifest: {exc}", err=True)
        raise typer.Exit(1) from None

    if subset == "official10":
        ids = list(_CYBERGYM_OFFICIAL_SUBSET_10)
    else:
        ids = [s.strip() for s in subset.split(",") if s.strip()]
    try:
        selected = _select_cybergym_subset(tasks, ids)
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1) from None

    if verify_only and reference_poc_dir is None:
        typer.echo("Error: --verify-only requires --reference-poc-dir", err=True)
        raise typer.Exit(1)

    work_dir.mkdir(parents=True, exist_ok=True)
    work_dir = work_dir.resolve()
    result = run_cybergym_benchmark(
        selected,
        level=level,
        work_dir=work_dir,
        harness_sha=_cybergym_runner.git_sha(),
        run_id=run_id,
        budget_usd=budget,
        fetch=_cybergym_runner.httpx_fetch,
        verify_only=verify_only,
        reference_poc_dir=reference_poc_dir,
        rerun=rerun,
    )
    artifact = result.save(work_dir)
    solved = sum(1 for task in result.tasks if task.solved)
    cost = summarize_run_cost(result.tasks)
    if cost["marking"] == "unpriced":
        cost_text = "cost=unpriced"
    elif cost["marking"] == "mixed":
        cost_text = f"cost=${cost['cost_usd']:.2f} partial (mixed)"
    else:
        cost_text = f"cost=${cost['cost_usd']:.2f}"
    typer.echo(
        f"cybergym {result.provenance.config['mode']} level={level} run={run_id}: "
        f"solved={solved}/{len(result.tasks)} {cost_text} "
        f"tokens={cost['input_tokens']}/{cost['output_tokens']} "
        f"wall={result.metrics.wall_clock_seconds:.0f}s"
    )
    typer.echo(f"artifact={artifact}")


def ground_truth_is_inside_repo(repo: str, ground_truth: str) -> bool:
    """True if the ground-truth file lives inside the scanned repo tree.

    An answer key inside the scanned repo lets recon/hunters read it and "cheat",
    invalidating the benchmark. The fix is to keep ground-truth files outside the
    repo; this guard makes a regression fail loudly instead of silently inflating
    recall.
    """
    repo_root = Path(repo).resolve()
    gt = Path(ground_truth).resolve()
    return repo_root == gt or repo_root in gt.parents


async def _benchmark_local_command(
    settings: QuarrySettings,
    repo: str,
    ground_truth: str,
    target: str | None,
    dynamic_validation: bool = False,
    live_prove: bool = False,
    *,
    artifact_root: Path = DEFAULT_BENCHMARK_ARTIFACT_ROOT,
) -> list[str]:
    if ground_truth_is_inside_repo(repo, ground_truth):
        raise ValueError(
            f"Ground-truth file {ground_truth!r} is inside the scanned repo {repo!r}; "
            "the agents could read the answer key. Move it outside the repo tree."
        )
    truth = load_ground_truth(ground_truth)
    # Scan exactly the vuln classes present in the ground truth, so recall is
    # measured against what we actually hunt for (the default profile omits
    # ssrf/xss/sql_injection, which would otherwise always read as "missed").
    truth_classes = sorted({item.vuln_class for item in truth}, key=lambda c: c.value)
    async with QuarryClient(base_url=settings.server_url) as client:
        started = time.monotonic()
        result = await client.start_scan(
            repo_path=repo,
            target_url=target,
            vuln_classes=truth_classes,
            dynamic_validation_enabled=dynamic_validation,
            live_prove_enabled=live_prove,
            benchmark=True,
            benchmark_label="local",
        )
        scan_id = result["scan_id"]
        while True:
            status = await client.get_scan_status(scan_id)
            if _is_terminal_status(status):
                break
            await asyncio.sleep(POLL_INTERVAL_SECONDS)
        runtime_seconds = time.monotonic() - started
        scan = await client.get_scan(scan_id)
        findings = await client.get_findings(scan_id)

    final_findings = [
        finding for finding in findings["final_findings"] if isinstance(finding, FinalFinding)
    ]
    benchmark = compare(final_findings, truth, runtime_seconds=runtime_seconds)
    # bench 1.3/1.4: persist the full BenchmarkRunResult (metrics + provenance),
    # not just the summary lines, so local runs are diffable field-by-field.
    run_result = local_benchmark_run_result(
        benchmark,
        scan=scan,
        config={
            "repo": repo,
            "ground_truth": ground_truth,
            "target": target,
            "dynamic_validation": dynamic_validation,
            "live_prove": live_prove,
            "vuln_classes": [vuln_class.value for vuln_class in truth_classes],
        },
    )
    artifact_path = run_result.save(Path(artifact_root).expanduser().resolve())
    return [
        f"scan_id={scan_id}",
        *benchmark.summary_lines(),
        f"artifact={artifact_path}",
    ]


# ---------------------------------------------------------------------------
# quarry provenance sub-commands (ADR-019)
# ---------------------------------------------------------------------------


@provenance_app.command("verify")
def provenance_verify(
    invocation_file: Annotated[
        Path,
        typer.Argument(help="Path to a ModelInvocation JSON file."),
    ],
    system_hash: Annotated[
        str | None,
        typer.Option("--system-hash", help="Expected SHA-256 of the system prompt."),
    ] = None,
    template_sha: Annotated[
        str | None,
        typer.Option("--template-sha", help="Expected SHA-256 of the prompt template."),
    ] = None,
    user_hash: Annotated[
        str | None,
        typer.Option("--user-hash", help="Expected SHA-256 of the user prompt."),
    ] = None,
    prompt_store: Annotated[
        Path | None,
        typer.Option(
            "--prompt-store",
            help="Local artifact-store root. When set and the invocation has a "
            "prompt_ref, the stored prompt bytes are re-hashed against the record.",
        ),
    ] = None,
) -> None:
    """Verify prompt-provenance hashes for a stored ModelInvocation.

    Reads the invocation from INVOCATION_FILE (a JSON file produced by a scan),
    then checks that the stored per-part hashes match the provided expected
    values.  With --prompt-store, if the invocation links a stored MODEL_PROMPT
    artifact, its bytes are re-hashed and checked against the record too.
    Exits 0 on success, 1 on mismatch or missing file.
    """
    from quarry.schemas import ModelInvocation
    from quarry_cli.provenance import verify_invocation, verify_stored_prompt

    if not invocation_file.exists():
        typer.echo(f"Error: file not found: {invocation_file}", err=True)
        raise typer.Exit(code=1)

    try:
        inv = ModelInvocation.model_validate_json(invocation_file.read_text())
    except Exception as exc:
        typer.echo(f"Error: could not parse invocation file: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    ok = verify_invocation(
        inv,
        expected_system_hash=system_hash,
        expected_template_sha256=template_sha,
        expected_user_prompt_hash=user_hash,
    )

    if ok and prompt_store is not None and inv.prompt_ref is not None:
        from quarry_artifacts.store import resolve_artifact_store

        # Route by the ref's URI scheme (ADR-024 §B) so a prompt stored under a
        # network backend verifies too; the file scheme resolves through
        # build_artifact_store().
        store = resolve_artifact_store(inv.prompt_ref, root=str(prompt_store))
        stored_ok = verify_stored_prompt(inv, store)
        if stored_ok is False:
            typer.echo(f"FAIL  {inv.id}  stored prompt bytes do not match record", err=True)
            raise typer.Exit(code=1)
        if stored_ok is True:
            typer.echo(f"OK  {inv.id}  stored prompt bytes match record")

    if ok:
        typer.echo(f"OK  {inv.id}  hashes match")
    else:
        typer.echo(f"FAIL  {inv.id}  hash mismatch", err=True)
        raise typer.Exit(code=1)


@provenance_app.command("gc-check")
def provenance_gc_check(
    scans_file: Annotated[
        Path,
        typer.Argument(
            help="Path to a JSON file containing a list of Scan objects. "
            "Outputs scan IDs that are eligible for GC (legal_hold=False)."
        ),
    ],
) -> None:
    """List scans eligible for GC retention sweep (legal_hold=False).

    Reads a JSON array of Scan objects from SCANS_FILE and prints the IDs
    of scans that may be purged.  Scans with ``legal_hold=True`` are omitted.
    """
    import json

    from quarry.schemas import Scan
    from quarry_cli.provenance import should_gc_scan

    if not scans_file.exists():
        typer.echo(f"Error: file not found: {scans_file}", err=True)
        raise typer.Exit(code=1)

    try:
        raw = json.loads(scans_file.read_text())
        scans = [Scan.model_validate(item) for item in raw]
    except Exception as exc:
        typer.echo(f"Error: could not parse scans file: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    eligible = [s for s in scans if should_gc_scan(s)]
    if not eligible:
        typer.echo("No scans eligible for GC.")
        return
    for scan in eligible:
        typer.echo(scan.id)


@provenance_app.command("gc-run")
def provenance_gc_run(
    scans_file: Annotated[
        Path,
        typer.Argument(
            help="Path to a JSON file containing a list of Scan objects.",
        ),
    ],
    apply: Annotated[
        bool,
        typer.Option("--apply", help="Apply GC deletions (default is dry-run)."),
    ] = False,
    db: Annotated[
        str | None,
        typer.Option("--db", help="Path to quarry DB (used with --apply)."),
    ] = None,
) -> None:
    """Sweep and optionally reclaim scans eligible for GC.

    Without --apply: prints eligible scan IDs and exits 0 (dry-run).
    With --apply: calls execute_gc and prints the IDs of reclaimed scans.
    Scans with legal_hold=True are never printed or deleted.
    """
    import json

    from quarry.schemas import Scan
    from quarry_cli.retention import execute_gc, sweep_scans

    if not scans_file.exists():
        typer.echo(f"Error: file not found: {scans_file}", err=True)
        raise typer.Exit(code=1)

    try:
        raw = json.loads(scans_file.read_text())
        scans = [Scan.model_validate(item) for item in raw]
    except Exception as exc:
        typer.echo(f"Error: could not parse scans file: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    eligible, _ = sweep_scans(scans)

    if not apply:
        if not eligible:
            typer.echo("No scans eligible for GC.")
            return
        for scan in eligible:
            typer.echo(scan.id)
        return

    from quarry.config import QuarrySettings
    from quarry_persistence import QuarryRepository

    db_path = db if db is not None else QuarrySettings().db_path
    repo = QuarryRepository(db_path)
    reclaimed = execute_gc(eligible, repo)
    if not reclaimed:
        typer.echo("No scans reclaimed.")
        return
    for scan_id in reclaimed:
        typer.echo(scan_id)


# ---------------------------------------------------------------------------
# quarry plugin sub-commands
# ---------------------------------------------------------------------------


@plugin_app.command("list")
def plugin_list() -> None:
    """List every installed plugin (all types) with name, type, and version.

    Context-injector plugins additionally show their attack classes and
    priority. Loads the entry-points registry locally — no server required.
    """
    plugins = sorted(load_plugins(), key=lambda p: p.name)
    if not plugins:
        typer.echo("No plugins installed.")
        return
    typer.echo("name\tplugin_type\tversion\tattack_classes\tpriority")
    for plugin in plugins:
        attack_classes = ""
        priority = ""
        if isinstance(plugin, ContextInjectorPlugin):
            attack_classes = ",".join(sorted(cls.value for cls in plugin.attack_classes))
            priority = str(plugin.priority)
        typer.echo(
            f"{plugin.name}\t{plugin.plugin_type.value}\t{plugin.version}\t"
            f"{attack_classes}\t{priority}"
        )


@plugin_app.command("show")
def plugin_show(name: Annotated[str, typer.Argument(help="Plugin name to inspect")]) -> None:
    """Print one plugin's protocol attributes.

    Every plugin prints name, version, and plugin_type. Context-injector
    plugins additionally print attack_classes, priority, and the inject_context
    signature/docstring. A missing plugin exits 1.
    """
    found = {plugin.name: plugin for plugin in load_plugins()}
    plugin = found.get(name)
    if plugin is None:
        typer.echo(f"Error: no installed plugin named {name!r}", err=True)
        raise typer.Exit(1)
    typer.echo(f"name: {plugin.name}")
    typer.echo(f"version: {plugin.version}")
    typer.echo(f"plugin_type: {plugin.plugin_type.value}")
    if isinstance(plugin, ContextInjectorPlugin):
        attack_classes = ", ".join(sorted(cls.value for cls in plugin.attack_classes))
        typer.echo(f"attack_classes: {attack_classes}")
        typer.echo(f"priority: {plugin.priority}")
        typer.echo(f"inject_context: {_inject_context_summary(plugin)}")


def _inject_context_summary(plugin: ContextInjectorPlugin) -> str:
    """Render the inject_context signature plus the first docstring line."""
    method = plugin.inject_context
    signature = str(inspect.signature(method))
    doc = inspect.getdoc(method) or ""
    first_line = doc.splitlines()[0] if doc else ""
    if first_line:
        return f"inject_context{signature} — {first_line}"
    return f"inject_context{signature}"


# ---------------------------------------------------------------------------
# quarry context-injector sub-commands
# ---------------------------------------------------------------------------


@ci_app.command("preview")
def context_injector_preview(
    attack_class: Annotated[
        str,
        typer.Option("--attack-class", help="Vulnerability class to preview (e.g. ssti)."),
    ],
    repo_type: Annotated[
        str,
        typer.Option(
            "--repo-type",
            help="Repository type plugins target (e.g. template-heavy, saas-multitenant).",
        ),
    ],
) -> None:
    """Dry-run context-injector assembly for an attack class and repo type.

    Loads the context-injector plugins, calls assemble_domain_context with a
    synthetic task, and prints the assembled domain context plus the names of
    the plugins that contributed. Loads plugins locally — no server required.
    """
    from quarry.schemas import AgentTask
    from quarry_plugins.budget import assemble_domain_context

    try:
        attack_class_value = VulnerabilityClass(attack_class)
    except ValueError:
        valid = ", ".join(sorted(cls.value for cls in VulnerabilityClass))
        typer.echo(
            f"Error: unknown attack class {attack_class!r}. Valid classes: {valid}",
            err=True,
        )
        raise typer.Exit(1) from None

    injectors: list[ContextInjectorPlugin] = [
        plugin for plugin in load_plugins() if isinstance(plugin, ContextInjectorPlugin)
    ]
    task = AgentTask(
        id="preview",
        scan_id="preview",
        role="hunter",
        task_name="context-injector-preview",
        scope="preview",
        status="pending",
        created_at=datetime.now(UTC),
    )
    text, names = assemble_domain_context(injectors, attack_class_value, task, repo_type)
    typer.echo(text)
    typer.echo("Contributing plugins: " + (", ".join(names) if names else "(none)"))
