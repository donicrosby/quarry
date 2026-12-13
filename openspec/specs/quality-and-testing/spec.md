# quality-and-testing Specification

## Purpose

Quarry's safety properties are only real if they are tested, and its tests must be
trustworthy: no live external calls, no flakes tolerated, and the deterministic guards
covered before any agentic stage ships. This capability defines the testing bar and the CI
checks that gate a release.

## Requirements

### Requirement: Layered test coverage of safety-critical behavior

The test suite SHALL cover, at minimum, schema and fingerprint stability, redaction, prompt
wrapping, model-output validation, the tool-runner guards, and integration idempotency,
across unit, integration, workflow, and golden tests.

#### Scenario: Guard behavior is locked by tests

- **WHEN** a safety guard (scope, allowed-hosts, redaction) is changed
- **THEN** a test asserting its behavior must pass

### Requirement: No live external calls in CI

Tests SHALL NOT make real model, chat, ticketing, or web calls; external interactions
SHALL be mocked or dry-run.

#### Scenario: CI runs offline

- **WHEN** the test suite runs in CI
- **THEN** it makes no real external network calls

### Requirement: Flakes are release blockers

An intermittently failing test SHALL be treated as a release blocker, not ignored or
retried away.

#### Scenario: Flaky test blocks release

- **WHEN** a test fails intermittently
- **THEN** the release is blocked until it is fixed

### Requirement: Deterministic guard gates before agentic stages

The deterministic reasoning-vagueness checks and the prompt-provenance guarantees SHALL be
covered by tests before an agentic stage that relies on them ships.

#### Scenario: Agentic stage requires its guard tests

- **WHEN** an agentic stage depends on the vagueness or provenance guards
- **THEN** those guards' tests must exist and pass before it ships

### Requirement: CI gate commands

CI SHALL run lint, type checks, the prompt lint, and the test suite before a release, and a
clean checkout SHALL pass them.

#### Scenario: Release requires the gate to pass

- **WHEN** a release is prepared
- **THEN** lint, type check, prompt lint, and tests all pass on a clean checkout

### Requirement: Warnings are errors in every test run and CI check

A warning raised while project code runs SHALL fail the run. Every pytest suite SHALL treat every warning as an error through the shared pytest configuration, locally and in CI. Every CI step that runs project code outside pytest SHALL enable warnings-as-errors in its environment. Warnings SHALL be fixed at their source: an unused plugin or import stops being loaded, never ignored. A blanket ignore SHALL NOT be configured.

#### Scenario: A warning-raising test fails the run

- **WHEN** a test in the unit, golden, integration or browser suite raises a warning that is not deliberately asserted with `pytest.warns`, locally or in CI
- **THEN** the warning is promoted to an error, that test fails, and the run exits nonzero; a subprocess run of a generated warning-raising test under the repo configuration proves it

#### Scenario: The enforcement is the shared configuration

- **WHEN** the pytest configuration in `pyproject.toml` is read
- **THEN** `filterwarnings` is exactly `["error"]` and `asyncio_default_fixture_loop_scope` is exactly `function` (behavior-preserving: every async fixture is function-scoped), and the policy test in `tests/unit/test_warnings_policy.py` fails if either value is changed or removed

#### Scenario: CI steps that run project code outside pytest fail on a warning

- **WHEN** CI runs `uv run quarry benchmark inventory`, `uv run python scripts/check_pinned_refs.py`, or `uv run python scripts/prompt_lint.py src`
- **THEN** each step sets `PYTHONWARNINGS=error` in its environment, and a warning raised by project code in the step makes the step exit nonzero

#### Scenario: A new project-code CI step cannot bypass the rule

- **WHEN** a step in `.github/workflows/ci.yml` runs project code outside pytest without `PYTHONWARNINGS=error`
- **THEN** the workflow policy check in `tests/unit/test_warnings_policy.py` fails, naming the step

#### Scenario: No ignore filter is configured

- **WHEN** the pytest warning configuration is inspected
- **THEN** it holds no `ignore` entry and no exception filter: the error promotion is its only entry, and the policy test fails on any other entry that is not a targeted exception

#### Scenario: An exception filter, if ever added, is targeted

- **WHEN** a warning filter other than the error promotion is configured
- **THEN** it names exactly one category and one module, carries a comment naming the upstream issue it works around, and a warning of the same category from any other module still fails the run; the policy check fails on any filter missing that shape

#### Scenario: The unused anyio plugin stops being loaded

- **WHEN** a suite run starts
- **THEN** the anyio pytest plugin is not registered (`-p no:anyio` in the shared pytest options), no ignore filter names its warning, and `anyio` remains importable as a library for its runtime dependents

#### Scenario: A re-loaded plugin or an added ignore fails the check

- **WHEN** the anyio pytest plugin is registered in a suite run, or an ignore filter appears in the pytest configuration
- **THEN** the policy test in `tests/unit/test_warnings_policy.py` fails

#### Scenario: Workflow finding construction completes under the policy

- **WHEN** a scan workflow constructs findings under the warnings-as-errors policy
- **THEN** no sandbox dynamic-import warning is raised and the scan completes; `tests/integration/test_e2e_temporal.py` passes under the policy

#### Scenario: The whole suites run with an empty warnings summary

- **WHEN** the whole unit, golden, integration and browser suites run on a clean checkout
- **THEN** every run's summary names zero warnings
