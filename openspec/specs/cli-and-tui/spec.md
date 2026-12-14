# cli-and-tui Specification

## Purpose

Operators drive Quarry through a CLI, watch scans in a TUI, and both talk to a local HTTP
API served by the same process that runs the worker. This capability defines that surface:
the commands and their safety-relevant flags, the API routes, the live status stream, and
graceful behavior when the server is not running.

## Requirements

### Requirement: Scan command surface

The CLI SHALL provide commands to run, list, show status of, cancel, resume, and re-render
(replay) a scan, plus a diff scan. `run` SHALL accept repository, target, focus, and the
opt-in live/authentication flags. An invalid focus SHALL fail fast with the valid classes.

#### Scenario: Invalid focus is rejected at the CLI

- **WHEN** `run` is given an unknown focus class
- **THEN** it exits with an error listing valid classes

#### Scenario: Replay re-renders without a new scan

- **WHEN** replay is requested for an existing scan
- **THEN** the report is re-rendered from stored state

### Requirement: HTTP API for scan lifecycle and observation

The server SHALL expose routes to start, list, get, cancel, resume, and replay scans, and
to read a scan's findings, integrations, and events, plus a health check. Requesting an
operation invalid for a scan's state SHALL return a conflict rather than proceeding.

#### Scenario: Cancel on a completed scan conflicts

- **WHEN** cancel is requested for an already-completed scan
- **THEN** the API responds with a conflict

#### Scenario: Health check responds

- **WHEN** the health endpoint is queried
- **THEN** it reports the server is available

### Requirement: Live event stream

The API SHALL expose a scan's workflow events, filterable by event type (including
`agent.*` prefix matching) and available as a stream, so the TUI can show live progress
including the current round.

#### Scenario: Agent events are filterable

- **WHEN** events are requested filtered to `agent.*`
- **THEN** only agent events are returned

### Requirement: Graceful behavior when the server is down

CLI commands that need the server SHALL exit cleanly with an actionable "server not
reachable" message when it cannot be reached, rather than crashing.

#### Scenario: Server unreachable is handled

- **WHEN** a CLI command runs with no server available
- **THEN** it exits cleanly telling the operator how to start the server

### Requirement: CLI plugin listing command

The CLI SHALL provide a `quarry plugin list` command that loads all installed plugins
via the entry-points registry and prints each plugin name, type, and version. For
context-injector plugins it SHALL also show attack classes and priority. The command
SHALL succeed without a running server.

#### Scenario: plugin-list-shows-all-installed-plugins

- **WHEN** `quarry plugin list` is invoked with context-injector and tool plugins installed
- **THEN** the output includes both plugin names and types, with context-injector
  plugins additionally showing attack classes and priority

#### Scenario: plugin-list-succeeds-without-server

- **WHEN** `quarry plugin list` is invoked with no Quarry server running
- **THEN** it prints the plugin list and exits 0

### Requirement: CLI plugin inspect command

The CLI SHALL provide a `quarry plugin show <name>` command that loads the named plugin
from the entry-points registry and prints its protocol attributes: name, version, and
plugin_type for every plugin, plus attack_classes, priority, and the inject_context
signature for context-injector plugins. Missing plugin SHALL exit 1.

#### Scenario: plugin-show-prints-full-detail-for-context-injector

- **WHEN** `quarry plugin show multitenant_isolation` is invoked
- **THEN** it prints the plugin name, version, type `context_injector`, attack classes,
  priority, and the `inject_context` method signature or docstring

#### Scenario: plugin-show-prints-base-attributes-for-non-context-injector

- **WHEN** `quarry plugin show opengrep` is invoked for the tool plugin `opengrep`
- **THEN** it prints name, version, and type `tool`, with no attack classes, priority, or
  inject_context signature

#### Scenario: plugin-show-missing-exits-with-error

- **WHEN** `quarry plugin show nonexistent_plugin` is invoked
- **THEN** it exits with code 1 and prints an error message naming the missing plugin

### Requirement: CLI scan run --plugins-active flag

The `quarry scan run` command SHALL accept a `--plugins-active` flag taking a
comma-separated list of plugin names. When set, the CLI SHALL pass the list through
StartScanRequest to the server, where it overrides the quarry.toml plugins_active
default. Absent flag SHALL leave behavior unchanged.

#### Scenario: plugins-active-flag-overrides-toml

- **WHEN** `quarry scan run --plugins-active multitenant_isolation --repo <path>` is invoked
  with `quarry.toml` `plugins_active` empty
- **THEN** the CLI sends `plugins_active: ["multitenant_isolation"]` in the `StartScanRequest`
  — the flag value, overriding the empty toml default

#### Scenario: plugins-active-flag-absent-leaves-behavior-unchanged

- **WHEN** `quarry scan run --repo <path>` is invoked without `--plugins-active`
- **THEN** the scan uses `quarry.toml` `plugins_active` as before (backward-compatible)

#### Scenario: plugins-active-flag-respects-benchmark-suppression

- **WHEN** placed in a benchmark run path, even if `--plugins-active` is set on the CLI
- **THEN** `plugins_active` is forced to empty (ASSUMED: the existing
  `effective_plugins_active` guard at run_scan.py:3487 applies downstream; coder must
  verify the guard fires after CLI override, not before)

### Requirement: Server StartScanRequest accepts plugins_active

The server StartScanRequest SHALL accept an optional plugins_active field. When non-None,
the server SHALL use it as the scan active plugin list. When None, the server SHALL fall
back to quarry.toml scan_defaults.plugins_active. Benchmark scans SHALL still force
plugins_active to empty per effective_plugins_active.

#### Scenario: server-honors-client-provided-plugins-active

- **WHEN** `StartScanRequest` posts with `plugins_active: ["multitenant_isolation"]`
- **THEN** the scan workflow receives `plugins_active=["multitenant_isolation"]`,
  overriding the toml default

#### Scenario: server-falls-back-to-toml-when-field-absent

- **WHEN** `StartScanRequest` posts with `plugins_active` omitted (None)
- **THEN** the scan workflow receives the `quarry.toml` `scan_defaults.plugins_active`
  value (backward-compatible with existing clients)

### Requirement: CLI context-injector preview command

The CLI SHALL provide a `quarry context-injector preview` command accepting
--attack-class (required) and --repo-type (required). It SHALL load all context-injector
plugins, call assemble_domain_context with a synthetic AgentTask, print the assembled
text, and list contributing plugin names. The command SHALL succeed without a running
server.

#### Scenario: preview-shows-domain-context-for-matching-plugins

- **WHEN** `quarry context-injector preview --attack-class ssti --repo-type template-heavy` is invoked
- **THEN** the output includes the `## Domain context: template_injection` block with
  placeholder text, and lists `template_injection` as a contributing plugin

#### Scenario: preview-shows-empty-when-no-plugin-matches

- **WHEN** `quarry context-injector preview --attack-class xss --repo-type generic` is invoked
  and no installed plugin matches both
- **THEN** the output shows empty domain context and an empty contributing-plugins list,
  exiting 0

#### Scenario: preview-succeeds-without-server

- **WHEN** `quarry context-injector preview --attack-class ssti --repo-type template-heavy` is
  invoked with no Quarry server running
- **THEN** it prints the domain context and contributing plugins, and exits 0

### Requirement: Server StartScanRequest accepts a per-scan cost cap

`StartScanRequest` SHALL accept an optional `budget_cap_usd` field. When set, the server SHALL pass it to the scan workflow as the per-scan cost cap; when absent, the server-configured default applies unchanged. A negative value SHALL be refused with a message.

#### Scenario: Override reaches the workflow

- **WHEN** a scan is started with `budget_cap_usd` set
- **THEN** `RunScanInput.budget_cap_usd` carries that value (extends "HTTP API for scan lifecycle and observation", following "Server StartScanRequest accepts plugins_active")

#### Scenario: Absent keeps the default

- **WHEN** a scan is started without the field
- **THEN** the cap is the configured `[budget] max_cost_per_scan_usd`, exactly as before this capability

#### Scenario: A negative cap is refused

- **WHEN** a request carries a negative `budget_cap_usd`
- **THEN** the request is refused with a message naming the field and no workflow starts

### Requirement: Scan usage is readable over the API

The server SHALL expose `GET /scans/{scan_id}/usage` returning the scan's model usage: call count, input and output tokens, per-(role, model) rows with a priced flag and cost, and a total marked priced, unpriced or mixed. An unknown scan SHALL return not-found.

#### Scenario: A priced scan reports its cost

- **WHEN** usage is read for a scan whose invocations all carry a price
- **THEN** the total is their sum and the marking is priced (extends "HTTP API for scan lifecycle and observation")

#### Scenario: An unpriced scan is marked, never free

- **WHEN** no invocation of the scan carried a price
- **THEN** the total cost is absent, the marking is unpriced, and the token counts are still returned

#### Scenario: A mixed scan is marked partial

- **WHEN** some invocations carry a price and others do not
- **THEN** the marking is mixed and the reported cost is the priced portion only

#### Scenario: An unknown scan is not-found

- **WHEN** usage is read for an unknown scan id
- **THEN** the response is 404

### Requirement: Scan proof artifacts are readable over the API

The server SHALL expose `GET /scans/{scan_id}/proofs` returning the scan's persisted proof artifacts with their evidence refs and quarantine marking. A scan with no proofs SHALL return an empty list; an unknown scan SHALL return not-found.

#### Scenario: Proofs are readable after completion

- **WHEN** proofs are read for a completed scan
- **THEN** each carries its `proof_type`, `evidence_refs` and quarantine flag (extends "HTTP API for scan lifecycle and observation")

#### Scenario: No proofs, empty list

- **WHEN** a scan produced no proof artifacts
- **THEN** the response is an empty list

#### Scenario: An unknown scan is not-found

- **WHEN** proofs are read for an unknown scan id
- **THEN** the response is 404
