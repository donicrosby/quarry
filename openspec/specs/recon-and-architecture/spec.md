# recon-and-architecture Specification

## Purpose

Before hunting, Quarry builds an understanding of the target: a recon orchestrator reads
layout and manifests, subsystem agents explore in parallel, and a synthesis step produces
an `ArchitectureDoc` describing languages, subsystems, entry points, trust boundaries, and
build commands. That document drives task emission: one hunt task per (vulnerability class,
scope). Recon is agent-driven and language-agnostic - no per-language detector code.

## Requirements

### Requirement: Agentic architecture mapping

Recon SHALL produce an `ArchitectureDoc` from a deterministic orchestrator pass plus
parallel subsystem agents and a synthesis step. It SHALL be language-agnostic, deriving
languages, subsystems, entry points, and trust boundaries without per-language detector
code.

#### Scenario: Architecture document is produced

- **WHEN** recon completes on a repository
- **THEN** an `ArchitectureDoc` with detected languages, subsystems, entry points, and
  trust boundaries is produced

#### Scenario: One subsystem failure does not fail the scan

- **WHEN** a single subsystem recon agent errors
- **THEN** recon continues and synthesizes from the successful subsystems

### Requirement: Non-executing mapping

Recon SHALL map the target by reading source and manifests; it SHALL NOT execute the
target application to discover its structure.

#### Scenario: Target app is not run during recon

- **WHEN** attack surface is derived
- **THEN** it comes from static reading, not from running the target

### Requirement: Task emission per class and scope

From the `ArchitectureDoc`, recon SHALL emit hunt tasks - one `AgentTask` per
(vulnerability class, scope) - carrying entry points, recon notes, and any domain context,
tagged with `source="recon"`.

#### Scenario: Tasks cover class and scope

- **WHEN** task emission runs over the architecture
- **THEN** one recon-sourced `AgentTask` is emitted per (vulnerability class, scope) pair
  in scope

### Requirement: Build system detection populates BuildCommand

Recon synthesis SHALL detect the target's build system from manifest files (Cargo.toml, package.json, pyproject.toml/setup.py, Makefile, go.mod, CMakeLists.txt) and populate `ArchitectureDoc.build_commands` with the corresponding build or run commands. `build_commands` SHALL NOT be hardcoded to an empty list when a recognized build system is present.

#### Scenario: Rust target yields cargo build

- **WHEN** recon runs against a repo containing Cargo.toml
- **THEN** the synthesized ArchitectureDoc contains a BuildCommand whose command builds the Rust target (e.g. `cargo build --release`)

#### Scenario: Unknown build system is an explicit skip, not a crash

- **WHEN** recon runs against a repo with no recognized build manifest
- **THEN** `build_commands` is empty AND the skip is recorded as an explicit reason (not an exception)

### Requirement: EntryPoint carries CLI invocation metadata

For CLI targets, `EntryPoint` SHALL carry `invocation: list[str]` (command + argv template) and `attacker_controlled_input` (one of `args`, `stdin`, `env`, `config_file`, `none`) so the prove stage can invoke the binary without guessing. These fields SHALL persist round-trip through the artifact store.

#### Scenario: vulnerable-cli recon produces invocation metadata

- **WHEN** recon runs against examples/vulnerable-cli
- **THEN** its CLI entry points include `invocation` containing the built binary path AND `attacker_controlled_input == "args"`

#### Scenario: Metadata survives persistence

- **WHEN** an ArchitectureDoc with invocation metadata is written to and read back from the artifact store
- **THEN** `invocation` and `attacker_controlled_input` are preserved exactly

### Requirement: ArchitectureDoc is persisted as a versioned artifact

In addition to its SQLite record, recon SHALL persist the ArchitectureDoc as a
versioned artifact via `LocalArtifactStore`, carrying `scan_ordinal` and
`artifact_version` stamps. The artifact SHALL be stored under
`ArtifactKind.ARCHITECTURE_DOC`.

#### Scenario: architecture_doc_written_to_artifact_store

- **WHEN** recon completes synthesis and produces an ArchitectureDoc
- **THEN** the doc is written to the artifact store with version stamps and the
  resulting `ArtifactRef` is recorded in the scan state

#### Scenario: architecture_doc_artifact_round_trips

- **WHEN** a hunt stage loads the ArchitectureDoc from the artifact store for
  cold-start resume
- **THEN** the deserialized doc matches the one written by recon, including all
  subsystems, entry points, and trust boundaries
