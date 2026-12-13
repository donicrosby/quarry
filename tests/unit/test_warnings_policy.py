"""Policy tests: a warning is an error in every test run and every CI check.

The shared pytest configuration promotes every warning to an error. These
tests fail closed when that policy is weakened: a changed configuration value,
an ignore filter, a re-loaded anyio plugin, or a project-code CI step that
runs without ``PYTHONWARNINGS=error``. A subprocess run proves the behavioral
half — a generated test that raises a warning exits nonzero under the
repository's own configuration.
"""

from __future__ import annotations

import importlib
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
CI_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"

_PROMOTION_ENTRY = "error"
# An exception filter's action: it lets one named warning through instead of
# promoting it. `error` is the promotion, handled separately.
_EXCEPTION_ACTIONS = frozenset({"ignore", "default", "once"})
_UPSTREAM_ISSUE_RE = re.compile(r"#.*(?:issue|github\.com/\S+/issues/\d+)", re.IGNORECASE)
_PROJECT_COMMAND_RE = re.compile(r"^\s*uv run (?:quarry|python)(?:\s|$)")
_PYTEST_RE = re.compile(r"\bpytest\b")

# Every step `ci.yml` runs that executes project code outside pytest, by
# command. Asserted exactly so a new or renamed step cannot go unclassified.
_EXPECTED_PROJECT_CODE_COMMANDS = {
    "uv run python scripts/check_pinned_refs.py",
    "uv run python scripts/prompt_lint.py src",
    "uv run quarry benchmark inventory",
}


def _pytest_ini() -> dict[str, Any]:
    with PYPROJECT_PATH.open("rb") as handle:
        document: Any = tomllib.load(handle)
    settings = document["tool"]["pytest"]["ini_options"]
    assert isinstance(settings, dict), "pyproject.toml has no [tool.pytest.ini_options]"
    return cast("dict[str, Any]", settings)


def _load_ci() -> dict[str, Any]:
    document: Any = yaml.safe_load(CI_PATH.read_text(encoding="utf-8"))
    assert isinstance(document, dict), "ci.yml did not parse to a mapping"
    return cast("dict[str, Any]", document)


def _jobs(workflow: dict[str, Any]) -> dict[str, Any]:
    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict), "workflow has no jobs mapping"
    return cast("dict[str, Any]", jobs)


def _parse_filter(entry: str) -> tuple[str, str, str, str, str]:
    """Split a warnings filter into action, message, category, module, lineno."""
    parts = entry.split(":")
    parts.extend([""] * (5 - len(parts)))
    action, message, category, module, lineno = parts[:5]
    return action, message, category, module, lineno


def _filter_policy_errors(entries: list[str], raw: str) -> list[str]:
    """Return every way *entries* breaks the policy (an empty list = compliant)."""
    errors: list[str] = []
    if _PROMOTION_ENTRY not in entries:
        errors.append("the 'error' promotion entry is missing")
    for entry in entries:
        if entry == _PROMOTION_ENTRY:
            continue
        action, message, category, module, lineno = _parse_filter(entry)
        if action not in _EXCEPTION_ACTIONS:
            errors.append(f"{entry!r}: {action!r} is not the promotion or an exception filter")
        if message or lineno:
            errors.append(f"{entry!r}: an exception filter names one category and one module only")
        if not category or not module:
            errors.append(
                f"{entry!r}: an exception filter names exactly one category and one module"
            )
        if not _UPSTREAM_ISSUE_RE.search(raw):
            errors.append(f"{entry!r}: no comment names the upstream issue it works around")
    return errors


def _project_code_steps(workflow: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """(job, command, step) for every step that runs project code outside pytest."""
    found: list[tuple[str, str, dict[str, Any]]] = []
    for job_name, job in _jobs(workflow).items():
        if not isinstance(job, dict):
            continue
        steps = cast("dict[str, Any]", job).get("steps", [])
        if not isinstance(steps, list):
            continue
        for step in cast("list[Any]", steps):
            if not isinstance(step, dict):
                continue
            step_dict = cast("dict[str, Any]", step)
            run = step_dict.get("run")
            if not isinstance(run, str) or _PYTEST_RE.search(run):
                continue
            for line in run.splitlines():
                if _PROJECT_COMMAND_RE.match(line):
                    found.append((job_name, line.strip(), step_dict))
    return found


def _unguarded_project_code_steps(workflow: dict[str, Any]) -> list[str]:
    """Step labels for every project-code step missing PYTHONWARNINGS=error."""
    problems: list[str] = []
    for job_name, command, step in _project_code_steps(workflow):
        env = step.get("env")
        value = cast("dict[str, Any]", env).get("PYTHONWARNINGS") if isinstance(env, dict) else None
        if value != "error":
            problems.append(f"{job_name}: {command}")
    return problems


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------


def test_pytest_configuration_promotes_every_warning_to_an_error() -> None:
    assert _pytest_ini().get("filterwarnings") == ["error"]


def test_pytest_configuration_pins_the_fixture_loop_scope() -> None:
    assert _pytest_ini().get("asyncio_default_fixture_loop_scope") == "function"


def test_pytest_configuration_unloads_the_anyio_plugin() -> None:
    addopts = _pytest_ini().get("addopts")
    assert isinstance(addopts, str)
    assert "-p no:anyio" in addopts


def test_filter_configuration_holds_no_blanket_entry() -> None:
    raw = PYPROJECT_PATH.read_text(encoding="utf-8")
    entries = _pytest_ini()["filterwarnings"]
    assert isinstance(entries, list)
    assert _filter_policy_errors([str(entry) for entry in cast("list[Any]", entries)], raw) == []


def test_blanket_ignore_filter_is_rejected() -> None:
    raw = PYPROJECT_PATH.read_text(encoding="utf-8")
    assert _filter_policy_errors(["error", "ignore"], raw) != []


def test_category_only_filter_is_rejected() -> None:
    raw = PYPROJECT_PATH.read_text(encoding="utf-8")
    assert _filter_policy_errors(["error", "ignore::DeprecationWarning"], raw) != []


def test_targeted_exception_with_an_upstream_comment_is_accepted() -> None:
    raw = "# works around upstream issue 12345\nfilterwarnings = [error]\n"
    entries = ["error", "ignore::DeprecationWarning:thirdparty.module"]
    assert _filter_policy_errors(entries, raw) == []


# ---------------------------------------------------------------------------
# the anyio plugin: unloaded, not ignored; the library stays importable
# ---------------------------------------------------------------------------


def test_anyio_plugin_is_not_registered(pytestconfig: pytest.Config) -> None:
    assert not pytestconfig.pluginmanager.hasplugin("anyio")


def test_anyio_remains_importable() -> None:
    importlib.import_module("anyio")


# ---------------------------------------------------------------------------
# CI steps that run project code outside pytest
# ---------------------------------------------------------------------------


def test_ci_project_code_steps_run_with_warnings_as_errors() -> None:
    workflow = _load_ci()
    commands = {command for _, command, _ in _project_code_steps(workflow)}
    assert commands == _EXPECTED_PROJECT_CODE_COMMANDS
    assert _unguarded_project_code_steps(workflow) == []


def test_ci_policy_names_an_unguarded_project_code_step() -> None:
    synthetic: dict[str, Any] = {
        "jobs": {
            "fixture-inventory": {
                "steps": [{"name": "inventory", "run": "uv run quarry benchmark inventory"}]
            }
        }
    }
    assert _unguarded_project_code_steps(synthetic) == [
        "fixture-inventory: uv run quarry benchmark inventory"
    ]


def test_ci_classifier_ignores_static_analysis_install_and_pytest_steps() -> None:
    synthetic: dict[str, Any] = {
        "jobs": {
            "ci": {
                "steps": [
                    {"run": "uv run pytest tests/unit -q"},
                    {"run": "uv run ruff check ."},
                    {"run": "uv run pyright"},
                    {"run": "uv run playwright install --with-deps chromium"},
                    {"run": "uv sync --group dev --frozen"},
                    {"run": "uvx --from 'vulture==2.16' vulture src --min-confidence 60"},
                ]
            }
        }
    }
    assert _project_code_steps(synthetic) == []


# ---------------------------------------------------------------------------
# behavioral proofs (subprocesses, deliberately outside this process's filters)
# ---------------------------------------------------------------------------

_PROBE_TEST = """\
import warnings


def test_warning_is_an_error() -> None:
    warnings.warn("warnings-policy probe", UserWarning)
"""


def _run_python(
    args: list[str], env: dict[str, str], **kwargs: Any
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, timeout=120, env=env, **kwargs)


def test_a_warning_fails_a_run_under_the_repository_configuration(tmp_path: Path) -> None:
    probe = tmp_path / "test_warnings_policy_probe.py"
    probe.write_text(_PROBE_TEST, encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if key != "PYTHONWARNINGS"}
    result = _run_python(
        [
            sys.executable,
            "-m",
            "pytest",
            str(probe),
            "-c",
            str(PYPROJECT_PATH),
            "-n",
            "0",
            "-p",
            "no:cacheprovider",
            "-q",
        ],
        env=env,
        cwd=REPO_ROOT,
    )
    output = result.stdout + result.stderr
    assert result.returncode != 0, f"a warning-raising test passed; pytest output:\n{output}"
    assert "warnings-policy probe" in output
    assert "UserWarning" in output


def test_pythonwarnings_error_makes_a_warning_fatal() -> None:
    env = dict(os.environ, PYTHONWARNINGS="error")
    result = _run_python(
        [sys.executable, "-c", "import warnings\nwarnings.warn('env probe', UserWarning)"],
        env=env,
    )
    assert result.returncode != 0
    assert "env probe" in result.stderr
