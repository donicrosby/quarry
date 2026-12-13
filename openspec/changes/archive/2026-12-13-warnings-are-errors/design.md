# Design

## Context

See proposal.md — Why. The requirement lives in
`openspec/specs/quality-and-testing/spec.md`, which carries five requirements;
"CI gate commands" names the gates (lint, types, prompt lint, tests) but no
warning policy. The delta adds one requirement and restates none.

The configuration today (`pyproject.toml`, `[tool.pytest.ini_options]`):
`addopts = "-n auto"`, `timeout = 300`, `asyncio_mode = "auto"`,
`filterwarnings = ["error::ResourceWarning"]`. Only `ResourceWarning` is an
error. No CI step sets `PYTHONWARNINGS`.

The autouse guard (`tests/conftest.py:145-155`) wraps every test in
`warnings.catch_warnings(record=True)` with
`warnings.simplefilter("always", ResourceWarning)` and fails the test on a
leaked `ResourceWarning`. Two consequences shape this design:

- `ResourceWarning` keeps its friendly failure path under the new policy: the
  guard's `always` filter outranks the ini `error` inside its context, and the
  guard fails the leaking test with its message. The guard is unchanged.
- The guard's recorder swallows every other during-test warning from pytest's
  summary (its `catch_warnings` is innermost while the test runs). A
  `-W always` census therefore cannot enumerate during-test warnings; the run
  under error promotion is the enumeration — each becomes a named failure.

## Measured evidence

All measurements at head `a24242e` in the worktree's own `.venv`
(Python 3.12.16, pytest 9.2.0, anyio 4.13.0, pytest-asyncio 1.4.0). Runs and
fetched sources are in the evidence bundle.

1. **CI census (from the brief).** Every pytest job's warnings summary is the
   same single line: `anyio/pytest_plugin.py:14: PytestRemovedIn10Warning:
   _pytest.python.CallSpec2 has been renamed to CallSpec.` No first-party
   warning appears in a CI summary.
2. **Local sample census** (`-W always -n 0`, every warning shown):
   `tests/unit/test_client.py` 12 passed / 1 warning;
   `tests/integration/test_e2e_temporal.py` 10 passed / 1 warning (59 s);
   `tests/unit/test_browser_login_resolver.py` 7 passed / 1 warning; the
   real-browser e2e pair (`QUARRY_BROWSER_TESTS=1`, Chromium headless shell
   151.0.7922.34) 15 passed / 1 warning. Every summary warning is the anyio
   line. Every run also prints the pytest-asyncio config-time warning inline
   (`pytest_asyncio/plugin.py:299`, `asyncio_default_fixture_loop_scope`
   unset) — emitted at configure time, not counted in the summary, so a
   summary-only census (CI's included) misses it.
3. **The anyio question, settled.** Installed anyio 4.13.0 imports
   `from _pytest.python import CallSpec2` at `pytest_plugin.py:14`; its
   `entry_points.txt` registers `[pytest11] anyio = anyio.pytest_plugin`;
   pytest 9.2.0's module `__getattr__` warns on `CallSpec2` access
   (`_pytest/python.py:1853-1856`). Nothing uses the plugin: grep for
   `anyio`, `anyio_backend`, `anyio_mode`, `mark.anyio`, `free_tcp_port`,
   `free_udp_port`, `pytest11` across `tests/`, `src/`, `scripts/`, `ci/`
   returns no hits. Released versions (sources fetched at the tags):
   4.14.0, 4.14.1 and 4.14.2 still import `CallSpec2` at runtime (line 14);
   **4.15.0 is the first release that stops** — the runtime import becomes
   `try: from _pytest.python import CallSpec except ImportError: CallSpec2 as
   CallSpec`, with `CallSpec2` only under `TYPE_CHECKING`, referencing
   pytest-dev/pytest#14742; 4.16.0 (latest) carries the fix. A released
   version therefore fixes the import — but the plugin is machinery nothing
   uses, so the chosen fix is to stop loading it (D1), not to bump.
4. **Mechanism proofs** (CLI `-o`/`-W` overrides and a scratch copy; no source
   edit in the worktree):
   - `-W error` with the plugin still loaded: pytest exits 3 at plugin import
     ("Error while loading plugin pytest11") — the `CallSpec2` warning raised
     as an error.
   - `-o filterwarnings=error -p no:anyio`: INTERNALERROR at
     `pytest_configure` — the pytest-asyncio config-time warning raised as an
     error (`plugin.py:299`).
   - The full trio `-o filterwarnings=error
     -o asyncio_default_fixture_loop_scope=function -p no:anyio`: the unit
     client file 12 passed and the browser resolver 7 passed, zero warnings.
   - The trio on the temporal e2e file: the first test hangs to pytest-timeout.
     The activation log shows `UserWarning: Module quarry_models.credibility
     was imported after initial workflow load.` raised as a retryable
     `ApplicationFailure` (type `UserWarning`) on every workflow task — an
     endless retry loop, not a clean failure. Trace: `run_scan.py:2543` →
     `candidate_sources.py:100` → the lazy import at `schemas.py:1053` → the
     sandbox importer's warning (`_importer.py:230`).
   - A controller-side pre-import (a scratch pytest plugin importing
     `quarry_models.credibility` before any test) does **not** help: the
     sandbox still warns. The module must ride the workflow package's own
     initial load.
   - A scratch copy of the tree with a commented preload of
     `quarry_models.credibility` in `src/quarry_workflows/__init__.py`: the
     whole e2e file **10 passed in 51 s** under the trio, zero warnings.
     `ruff check` and `vulture --min-confidence 60` (with
     `ci/vulture_allowlist.py`) are clean on the scratch `src/`. Measured with
     the plain import form; D4's prescribed form adds an explicit reference
     and sorted placement so pyright strict passes too — the preload
     mechanism is unchanged, and the build re-runs this e2e proof (task 2.5).
   - The deliberate-warning test under the trio:
     `tests/unit/test_http_forging.py::test_multipart_ignores_body_when_populated`
     fails (1 failed, 14 passed). The construction warning is asserted
     (`pytest.warns` at line 132), but `http_request_activity` re-validates the
     spec from JSON (`dynamic_http.py:214`) and the validator warns again
     outside the assertion.
   - `PYTHONWARNINGS=error` probe:
     `python -c "import warnings; warnings.warn('probe', UserWarning)"` exits
     1 with the env var, 0 without.
   - The three outside-pytest steps under `PYTHONWARNINGS=error` all exit 0:
     `quarry benchmark inventory` (total_classes=21 huntable=20
     benchmarkable=15), `check_pinned_refs.py` ("All GitHub Actions and remote
     pre-commit hooks are pinned to commit SHAs."), `prompt_lint.py src`
     ("prompt-lint: OK — no prompt text in Python source").
5. **First-party warning inventory.** The only `warnings.warn` in `src/` is
   `schemas.py:2065` (multipart + body, `UserWarning`) — deliberate product
   behavior pinned by `openspec/specs/dynamic-validation-live-http/spec.md`,
   "Multipart request body support", scenario
   `multipart-and-body-mutually-exclusive` ("validation at the schema boundary
   SHALL warn when both are populated"). The only warning-filter call in
   `tests/` is the conftest guard. The sandbox dynamic-import warning is the
   other first-party source the sample surfaced; the full-suite run under the
   policy is the authoritative census (the guard hid during-test warnings from
   every summary census — the e2e census file contains zero hits for the
   sandbox warning although it fires on every workflow task).

## Goals / Non-Goals

**Goals:**

- A warning fails every test run, locally and in CI, in every suite.
- Every CI step that runs project code outside pytest fails on a warning.
- Every warning fixed at its source; nothing unused loaded only to be silenced.
- The policy enforced by a check that runs in every suite and fails closed.
- The whole suites green with an empty warnings summary, counts recorded.

**Non-Goals:**

- No dependency change; `uv.lock` untouched.
- `-n auto` and the worker count unchanged; the ResourceWarning guard unchanged.
- No instruction-file edit by the build (the row is named below for the landing).
- No warning policy for third-party static-analysis tools (ruff, pyright,
  vulture, hadolint): they do not execute project code.
- No benchmark threshold or score change.

## Decisions

### D1. Unload the unused anyio plugin; do not bump, do not filter

`addopts` gains `-p no:anyio`. The plugin is registered by the `pytest11` entry
point and nothing in the project uses its marks or fixtures (measured, §3).
Unloading removes the warning at its source and drops the plugin's unused
hooks from every run. Rejected: bumping anyio to ≥4.15.0 — a transitive
dependency change (lockfile churn) to keep loading machinery nobody uses; a
targeted ignore filter — refused while unloading is available (and a release
fixes the import besides). Fail-closed: a future test that needs the anyio
mark fails loudly under the policy (unknown-mark warning → error) until the
plugin is deliberately re-enabled. The anyio library stays importable for its
runtime dependents — uv.lock's four anyio dependents are httpx, openai,
sse-starlette and starlette (measured).

### D2. `filterwarnings = ["error"]` replaces `["error::ResourceWarning"]`

The single entry subsumes the old one and applies to every invocation — local,
CI, every suite — because it lives in the shared configuration. The guard's
`always` filter for `ResourceWarning` still outranks it inside the guard
context, so leaking tests keep the guard's friendly failure (Context).

### D3. `asyncio_default_fixture_loop_scope = "function"` — the warning's own directive

Without it, error promotion raises the pytest-asyncio config-time warning as
an INTERNALERROR at `pytest_configure` (measured, §4). The value `function`
preserves today's behavior: every async fixture in `tests/conftest.py` is
function-scoped, and every broader-scoped fixture in the tree is sync
(verified). The warning text itself directs setting the option explicitly.

### D4. Preload `quarry_models.credibility` in `quarry_workflows/__init__.py`

The sandbox warns when a module is imported after initial workflow load; the
warning becomes a retryable failure under the policy and the workflow task
retries forever (measured, §4). Package initialization runs during the initial
load of every registered workflow, so a commented preload import there puts
the module in the initial set for all of them — covering the three constructor
modules (`candidate_sources.py`, `diff_scan.py`, `exploitation_loop.py`) and
future ones. The validator's lazy import stays: its comment
(`schemas.py:1050-1052`) documents the circularity (credibility imports
`quarry.schemas` and `quarry.panel_config`). Rejected: a top-level import in
`schemas.py` (circular); sandbox passthrough modules (weakens the sandbox,
three wiring sites); catching or ignoring the warning (refused); moving the
derivation out of the validator (breaks the every-construction-site invariant
its docstring names); a controller-side pre-import (measured insufficient).

Form: `import quarry_models.credibility` at its sorted position in the
package's import block (plain imports sort before from-imports), with the
reason comment, plus a module-level explicit reference after the import
block: `_ = quarry_models.credibility`. No ignore comment in any tool's
syntax. Probed in the worktree's own `.venv` (the toolchain §Measured evidence
names; `src/` identical to the pinned head): each form was appended to
`src/quarry_workflows/__init__.py`, checked on the file with pyright (strict,
the pyproject config), ruff check, ruff format --check and vulture
(`--min-confidence 60` with `ci/vulture_allowlist.py`), then reverted
byte-identical.

- The earlier `# noqa: F401` form fails pyright strict:
  `Import "quarry_models.credibility" is not accessed (reportUnusedImport)`,
  1 error — pyright does not honor noqa (ruff and vulture pass it). The
  repository's zero-ignore policy bans `# pyright: ignore`, so the form is
  refused: it cannot satisfy both this preload and the pyright battery
  (task 4.4).
- A same-name alias (`import quarry_models.credibility as credibility`)
  fails pyright (`reportUnusedImport`) and ruff (`F401`) alike: a dotted
  import aliased to its last component is not a re-export. Rejected.
- The prescribed form: pyright 0 errors; ruff check clean; ruff format
  --check clean; vulture clean. An import smoke test proves the mechanism:
  after `import quarry_workflows`, `quarry_models.credibility` is in
  `sys.modules`. The e2e proof under the trio (§4) was measured with the
  plain import; the build re-runs it with this form (task 2.5).

The module is pure (enum, typing, `quarry.panel_config`, `quarry.schemas`;
no import-time I/O), so the preload is sandbox-safe.

### D5. The deliberate multipart/body warning stays; the test asserts both emissions

The warning is product behavior pinned by its own spec (§5). The round-trip
test gains a second `pytest.warns` around the activity call, asserting the
re-validation emission (`dynamic_http.py:214` → `schemas.py:2065`). Rejected:
removing the warning (violates the pinned scenario); suppressing it at the
re-validation site (ignore-style). Warnings captured by `pytest.warns` do not
enter the summary, so the empty-summary acceptance holds.

### D6. `PYTHONWARNINGS=error` at step level on exactly the three project-code steps

The steps: `uv run quarry benchmark inventory` (benchmark-gate),
`uv run python scripts/check_pinned_refs.py` and
`uv run python scripts/prompt_lint.py src` (static). All three run clean under
the env var today (measured, §4). Rejected: a workflow-level env — it would
arm warnings in third-party installers (e.g. `playwright install`) outside the
rule's scope. The policy check's classification: a step whose `run` executes
`uv run quarry …` or `uv run python …` runs project code (pytest invocations
excluded — covered by D2). Excluded because they do not execute project code:
ruff/pyright (static analysis), uvx vulture (parses source), hadolint, the
docker build (Dockerfile RUN lines install only), the openspec gate (node),
shell-only steps. The classification is scoped to `.github/workflows/ci.yml`;
the sibling workflows are outside it: `quarry-scan.yml` is a reusable
`workflow_call` workflow that runs quarry code in a consumer's CI on a
caller-pinned ref (never dispatched on this repository — ci.yml contains no
`uses:` of it), and `release.yml` (tag-only) runs no project code
(`uv export`, cosign, gh, docker).

### D7. The policy check is a unit test, not a new CI step

`tests/unit/test_warnings_policy.py` asserts: the config values (tomllib);
the anyio plugin unregistered in the live session
(`config.pluginmanager.hasplugin("anyio")` is False) and anyio importable;
no ignore entry, and any exception filter matching the targeted shape (values
via tomllib, the upstream-issue comment via the raw text); the workflow
classification above (yaml — precedent: `tests/unit/test_sarif_ci_integration.py`);
and the subprocess behavioral proof (a generated warning-raising test run
under the repo config with `-n 0`, asserting a nonzero exit naming the
warning). It runs in every suite, local and CI — no new CI surface. Rejected:
a standalone script plus CI step (same guarantee, more surface, CI-only).

### D8. No exception filter is needed; the shape is pinned for the future

Every warning the census surfaced has a source fix (D1, D3, D4, D5), so the
configuration holds exactly `["error"]` — no ignore, no exception. The
exception shape (one category and module, a comment naming the upstream
issue, other modules still fail) is pinned as a scenario so a future change
cannot smuggle in a blanket ignore.

## Risks / Trade-offs

- The full-suite run under the policy may surface first-party warnings the
  guard hid from every summary census. Each is fixed at its source (a build
  task), never ignored; the run under the policy is the authoritative census.
- The policy without the fixes is catastrophic — a startup crash (anyio,
  pytest-asyncio) or a retry hang (the sandbox import), all measured. The
  config change and the fixes land together.
- The preload pulls `quarry_models.credibility` into every `quarry_workflows`
  import; the module is pure and light (D4).
- The subprocess proof adds a few seconds per suite run; bounded with `-n 0`
  and a subprocess timeout.
- The real-browser e2e needs the pinned Chromium build locally
  (`playwright install chromium`); CI installs it already.

## Migration Plan

- One build commit set: the config trio (D2, D1, D3), the preload (D4), the
  test assertion (D5), the three step envs and the stale comment update (D6;
  `.github/workflows/ci.yml:142` still reads "ResourceWarning-as-error"), the
  policy test (D7).
- Instruction-file row, named here and applied at the landing under the
  approval flow for instruction files (never by the build), under
  `## Testing` in `AGENTS.md`: "Warnings are errors: `filterwarnings =
  ["error"]` fails every test run on any warning, locally and in CI; CI steps
  that run project code outside pytest set `PYTHONWARNINGS=error`."
- Close through the CLI after the reviews; the fold adds exactly one
  requirement to `quality-and-testing`.

## Open Questions

None. The anyio question (a released version fixes the import; the plugin is
unused, so it stops being loaded), the pytest-asyncio config-time warning, the
sandbox dynamic-import warning and the deliberate-warning collision are all
settled with the measurements above.
