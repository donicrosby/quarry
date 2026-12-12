# live-recon Specification

## Purpose
Before exploitation, an agent explores the authorized running target to build a live attack map correlated with the code. This capability defines that live reconnaissance: it feeds the exploitation loop and only runs when live traffic is authorized; unexploited surface is not itself a finding. Live reconnaissance mirrors the recon phase of the Shannon reference pentester.

## Requirements

### Requirement: Agentic live reconnaissance of the running target

An agent SHALL explore the authorized running target and produce a live attack map —
reachable endpoints, observed behaviors, parameters, and authentication surface —
correlating live responses with the code context that code recon already produced
(grey/white-box). Live recon SHALL run only when live traffic is authorized and SHALL
send requests solely through the guarded `http_request` path.

#### Scenario: Live attack map correlated with code

- **WHEN** live recon runs against an authorized target
- **THEN** it emits a live attack map of reachable endpoints and behaviors
- **AND** entries are correlated with the corresponding code entry points where known

#### Scenario: No live recon without authorization

- **WHEN** live traffic is not authorized (no `--dynamic-validation`/target)
- **THEN** live recon does not run and no `http_request` is sent

### Requirement: Live recon feeds exploitation, not the report directly

The live attack map SHALL be input to the exploitation loop, not a finding source on
its own; unexploited surface is reconnaissance, not a vulnerability.

#### Scenario: Map drives exploitation

- **WHEN** live recon produces an attack map
- **THEN** the exploitation loop consumes it to select and attempt exploits
- **AND** map entries with no confirmed exploit do not appear as findings

### Requirement: Live attack-map entries carry their source

Every `LiveAttackMapEntry` SHALL carry a `source` field distinguishing entries
derived from code analysis (`code_analysis`) from entries discovered by a live
crawler (`crawl`). Code-analysis entries SHALL default to `code_analysis` so
existing producers are unchanged, and merging crawl entries SHALL NOT discard
the code correlation (`code_file` / `code_function`) of a code-analysis entry.

#### Scenario: crawl-derived entries are attributed

- **WHEN** a crawler produces attack-map entries and they are merged with
  code-analysis entries
- **THEN** each entry reports whether it came from `crawl` or `code_analysis`

#### Scenario: merge preserves code correlation

- **WHEN** a crawl entry and a code-analysis entry share a method and path
- **THEN** the merged entry keeps the code-analysis entry's `code_file` and
  `code_function` while recording that a crawl also reached it
