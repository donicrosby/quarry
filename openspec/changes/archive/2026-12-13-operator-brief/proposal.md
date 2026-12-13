# Proposal

## Why

An operator often already knows something about a target: a bug description, a sanitizer crash log, a note from a prior audit. A scan has no way to take that in, so the knowledge sits outside the loop or is pasted into a prompt by hand. A scan takes an operator brief: ordered documents that enter the loop as target-controlled context.

## What Changes

- A scan request gains an operator brief: an ordered list of named text documents, persisted with the scan and replayed on resume.
- Brief documents are rendered into the hunt, gapfill and prove prompts as target content: scrubbed and tagged, never as instructions. The validation prompt is unchanged, preserving validator independence. The brief rides the prompt-builder's scrub-and-tag evidence path, not the context-injector plugin seam, so it survives `benchmark=True`.
- The brief is bounded by a per-document size and a document count; a brief over either bound is refused at submission with a message naming the bound. The numeric bounds are the operator's to set.
- The report and the scan's provenance record which brief documents the scan ran with.

## Capabilities

### New Capabilities

`operator-brief`: operator-supplied context enters a scan safely and is recorded with it.

### Modified Capabilities

The brief's target-content contract extends `prompt-injection-defense` › "Untrusted content is wrapped" and "Target content is evidence, never instruction"; it is stated in the `operator-brief` capability (the sibling citation `operator-brief` › "Brief content is target content" pins it there) and cites those requirements rather than restating them. `context-injector` is rejected as the home: its seam renders domain context into the developer part and is opt-in via `plugins_active`, which benchmark scans force empty. Role delivery cites `adversarial-validation` › "Validator independence boundary"; recording cites `reporting-and-replay` › "Report contents" and `provenance-and-manifest` › "Scan manifest and invocation records".

## Non-goals

- Structured tips such as sink lists or class hints held as data. The brief is prose.
- Merging the brief into the knowledge base, whose notes stay model-generated.
- A brief editor in the TUI.

## Impact

- **Safety**: the brief widens the prompt's target-controlled surface. It follows the same chokepoint as every other target-controlled input.
- **Compatibility**: a scan without a brief behaves exactly as today. The brief is scan input, not a plugin, so the benchmark plugin-suppression (`plugins_active` forced empty) does not drop it.
