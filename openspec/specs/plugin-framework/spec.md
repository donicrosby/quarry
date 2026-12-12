# plugin-framework Specification

## Purpose

Quarry is extended without modifying its core: plugins are discovered through
entry points, validated at load, and given a uniform identity and lifecycle. This
is the substrate the concrete plugin kinds (lifecycle hooks, context injectors)
build on, so that adding a capability means shipping a package rather than patching
the pipeline.

## Requirements

### Requirement: Unified plugin protocol
The system SHALL define a single `Plugin` protocol with `name`, `version`, and `plugin_type`
attributes, and a `PluginType` enumeration covering at least `tool`, `finding_sink`, and
`lifecycle_hook`. Any object implementing these attributes SHALL satisfy the protocol.

#### Scenario: Object satisfies the Plugin protocol
- **WHEN** an object defines `name: str`, `version: str`, and `plugin_type: PluginType`
- **THEN** `isinstance(object, Plugin)` returns `True`

#### Scenario: Object missing a required attribute does not satisfy the protocol
- **WHEN** an object is missing `plugin_type`
- **THEN** `isinstance(object, Plugin)` returns `False`

### Requirement: Plugin discovery via a single entry-point group
The system SHALL discover all plugins exclusively through the `quarry.plugins` Python
entry-points group. The system SHALL NOT load plugins from arbitrary filesystem paths.

#### Scenario: Plugin registered via entry-point is discovered
- **WHEN** a package registers a plugin object under the `quarry.plugins` entry-point group
- **THEN** `load_plugins()` returns an object satisfying the `Plugin` protocol with a matching
  `name`

#### Scenario: No entry-points registered
- **WHEN** no packages register anything under `quarry.plugins`
- **THEN** `load_plugins()` returns an empty list without raising

### Requirement: Fail-soft plugin loading
The system SHALL isolate a failure loading one plugin from all other plugins: if a single
entry-point raises during load, that plugin is skipped and all other plugins still load.

#### Scenario: One plugin fails to load, others still load
- **WHEN** two plugins are registered under `quarry.plugins` and one raises an exception during
  `entry_point.load()`
- **THEN** `load_plugins()` returns the successfully-loaded plugin and does not raise

### Requirement: Agent tool registry sources from the unified loader
The agent tool registry SHALL derive its `tool`-typed plugins from the unified `quarry.plugins`
loader (merged with built-in tools), while preserving the existing tool registry's public
return type and the set of tools it previously returned via the `quarry.tools` group.

#### Scenario: Previously available tools remain available after migration
- **WHEN** the tool registry is loaded after migrating tool registration onto `quarry.plugins`
- **THEN** the returned registry still contains the `opengrep` and `treesitter_query` tools and
  all built-in tools

### Requirement: Finding-sink registry sources from the unified loader
The finding-sink list (`default_sinks()`) SHALL derive its `finding_sink`-typed plugins from the
unified `quarry.plugins` loader, while preserving the existing set of default sinks and the
existing end-of-scan delivery behavior.

#### Scenario: Previously available sinks remain available after migration
- **WHEN** `default_sinks()` is called after migrating sink registration onto `quarry.plugins`
- **THEN** the returned list still contains the `file`, `jira_dry_run`, and `slack_dry_run` sinks

### Requirement: Deterministic tempfile-race scanner

A deterministic scanner activity registered under `quarry_plugins.vuln_classes` SHALL regex-scan source files for unsafe tempfile patterns: predictable names in `/tmp` or `/var/tmp`, deprecated APIs (`tempfile.mktemp()`, `os.tmpnam()`, C `tmpnam()`), and `mktemp` invocations lacking `--tmpdir` or using a fixed template prefix.

#### Scenario: predictable-tmp-name-is-detected

- **WHEN** a source file contains an `open()` call constructing a path under `/tmp` with a predictable name component
- **THEN** the scanner emits a candidate finding citing the file and line

#### Scenario: deprecated-mktemp-api-is-detected

- **WHEN** a source file calls `tempfile.mktemp()` or `tmpnam()`
- **THEN** the scanner emits a candidate finding with evidence kind `deprecated_tempfile_api`

#### Scenario: safe-tempfile-usage-is-not-flagged

- **WHEN** a source file uses `tempfile.mkstemp()` or `mktemp --tmpdir`
- **THEN** the scanner produces no candidate for that line

### Requirement: Deterministic terminal-escape scanner

A deterministic scanner activity registered under `quarry_plugins.vuln_classes` SHALL regex-scan source files for unsanitized terminal-output patterns: user-controlled data reaching `print()`/`echo`/`printf`/`write()` to stdout/stderr without an ANSI-escape-stripping pass, in CLI-facing code paths.

#### Scenario: unsanitized-print-of-user-input-is-detected

- **WHEN** a source file echoes user-controlled input to stdout in a CLI handler via `print()` or `echo` without escape filtering
- **THEN** the scanner emits a candidate finding with evidence kind `unsanitized_terminal_output`

#### Scenario: sanitized-output-is-not-flagged

- **WHEN** a source file strips ANSI escape sequences from user input before printing
- **THEN** the scanner produces no candidate for that line
