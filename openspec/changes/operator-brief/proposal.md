# Proposal

## Why

An operator often already knows something about a target: a bug description, a sanitizer crash log, a note from a prior audit. A scan has no way to take that in, so the knowledge sits outside the loop or is pasted into a prompt by hand. A scan takes an operator brief: ordered documents that enter the loop as target-controlled context.

## What Changes

- A scan request gains an operator brief: an ordered list of named text documents, persisted with the scan and replayed on resume.
- Brief documents are rendered into the hunt, gapfill, validation and prove prompts as target content: scrubbed and tagged, never as instructions.
- The size of the brief is bounded. A document over the bound is refused when the scan is submitted.
- The report and the scan's provenance record which brief documents the scan ran with.

## Capabilities

### New Capabilities

`operator-brief`: operator-supplied context enters a scan safely and is recorded with it.

### Modified Capabilities

None by this proposal. The planner moves an ADDED block into `context-injector` or `prompt-injection-defense` where one of them already owns the behavior.

## Non-goals

- Structured tips such as sink lists or class hints held as data. The brief is prose.
- Merging the brief into the knowledge base, whose notes stay model-generated.
- A brief editor in the TUI.

## Impact

- **Safety**: the brief widens the prompt's target-controlled surface. It follows the same chokepoint as every other target-controlled input.
- **Compatibility**: a scan without a brief behaves exactly as today.
