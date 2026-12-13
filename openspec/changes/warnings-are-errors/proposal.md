# Proposal

## Why

Warnings are not errors today: only `ResourceWarning` fails a test, and every CI
pytest job prints the same third-party deprecation while a first-party
workflow-sandbox violation hides behind a warning the summary never shows. A
warning that does not fail the run is a defect that ships — under
warnings-as-errors the temporal e2e scan hangs on a dynamic-import warning the
current policy merely records. The standing rule for this project: every
warning is fixed at its source, and a warning is an error in every test run,
locally and in CI, and in every CI step that runs project code.

## What Changes

- The shared pytest configuration promotes every warning to an error
  (`filterwarnings = ["error"]`), so every run — local or CI, every suite —
  inherits the policy.
- The unused anyio pytest plugin stops being loaded (`-p no:anyio`); nothing in
  the project uses its marks or fixtures. No dependency change.
- The pytest-asyncio config-time warning is fixed at its source:
  `asyncio_default_fixture_loop_scope` set explicitly to `function`
  (behavior-preserving — every async fixture is function-scoped).
- The workflow sandbox's dynamic-import warning is fixed at its source:
  `quarry_models.credibility` preloaded during initial workflow load, so the
  schema validator's documented lazy import no longer imports dynamically
  inside the sandbox.
- The one deliberate product warning (multipart + body) stays — its own spec
  pins it; the round-trip test asserts both emissions.
- The three CI steps that run project code outside pytest
  (`uv run quarry benchmark inventory`, `uv run python scripts/check_pinned_refs.py`,
  `uv run python scripts/prompt_lint.py src`) set `PYTHONWARNINGS=error`.
- A policy test enforces all of the above in every suite and fails closed: a
  weakened config, a re-loaded plugin, an ignore filter, or a new project-code
  CI step without the env var fails the suite.
- The whole suites run green with an empty warnings summary; the stale CI
  comment naming ResourceWarning-as-error is updated.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `quality-and-testing`: gains one requirement — warnings are errors in every
  test run and CI check. The five existing requirements are untouched.

## Impact

- `pyproject.toml` (`[tool.pytest.ini_options]`); `src/quarry_workflows/__init__.py`
  (a commented preload import, explicitly referenced); `tests/unit/test_http_forging.py` (assert the
  re-validation emission); new `tests/unit/test_warnings_policy.py`;
  `.github/workflows/ci.yml` (three step envs, one comment).
- No dependency change (`uv.lock` untouched); no schema, config-surface or
  workflow-behavior change; the autouse ResourceWarning guard unchanged.
- An instruction-file row is named in design.md; instruction files are
  approval-gated and applied at the landing, never by the build.
