# Proposal

## Why

The prove loop's crash-input tool keeps rejecting the model's payloads. In a live run,
ten `write_target_input` calls failed to decode, and six of them lost exactly one
character inside a uniform base64 run (`AAAA…`, `////…`) — the one base64 length that
cannot decode. Models cannot reliably transcribe long uniform runs, and the two-encoding
contract (`text`, `base64`) gave the model no faithful way to express short binary, so it
sometimes sent raw bytes under `base64`. Every rejected call burned a turn with nothing
stored and no run. Separately, every *accepted* binary payload in that run decoded to a
structurally invalid ELF (one extra ident pad byte shifting every field), so every run
exited clean and the loop proved nothing — a deeper layer that encoding tolerance alone
does not touch. This change makes the encoding contract faithful so the loop stops
wasting turns on decode failures; the structural layer is addressed by a follow-up
amendment (see Open questions).

## What Changes

- Add a `hex` encoding to `write_target_input` alongside `text` and `base64`; an odd
  digit count is a precisely nameable error.
- Normalize `base64` safely before decoding: strip whitespace, code fences and characters
  that cannot occur in valid base64, and complete missing padding. Refuse content carrying
  a raw-byte signature instead of stripping it to bytes. Never insert, delete or substitute
  a data character to make content decode (no single-character repair). Hex normalization
  strips whitespace only. Measured to recover two of the ten failed payloads.
- Make every decode refusal actionable: name the likely cause and the fix (a lost character
  in a repeated run → shorter chunks or hex/text; raw bytes sent as base64 → encode them or
  use text/hex; odd hex length → the digit count). Errors flow back through the loop's
  existing tool-failure feedback; the turn is not lost, nothing is stored, no run happens.
- The crash-input prompt names the three encodings and the choice rule (text for text, hex
  for short binary, base64 only for long binary), shipped as a new template version.

### Non-goals

- No single-character repair of corrupted base64: it reached the stated intent for none of
  the six run-corrupted payloads and silently mutates bytes on a byte-fidelity tool.
- No size cap as the fix: the failure mode exists at every payload length.
- The declarative composition grammar and structural sanity checks are a follow-up
  amendment, not this change.
- No change to the propose→run→feedback loop, the crash oracle, the run cap, or quarantine.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `crash-input-proofs`: the write tool gains a faithful encoding contract — text/base64/hex
  decode to exact bytes, safe base64 normalization that never guesses a byte, and actionable
  decode errors that reach the model as tool feedback — and the crash-input prompt names the
  encodings and the choice rule. Added requirements; the existing loop, crash-classification,
  proof and run-cap requirements are unchanged.

## Impact

- `src/quarry_tools/target_input_tool.py` — the encoding enum, normalization and decode errors.
- `src/quarry_activities/crash_input.py` — the prompt version constant.
- `prompts/prove/crash_input.1.1.0.j2` — a new template version (the shipped `1.0.0` is immutable).
- Tests: the write-tool unit tests and the crash-input turn tests.
- No dependency changes. No `AGENTS.md` change: the crash-input bullet describes the
  propose→run→feedback loop, which is unchanged; the encoding contract is tool-level detail
  owned by the `crash-input-proofs` spec.

## Open questions

### Composition grammar with structural sanity checks — decided, deferred to a follow-up amendment

A declarative composition grammar (hex fragments + repeated runs + tail, expanded by the
tool, no evaluation) with structural sanity checks (refuse a non-canonical ELF ident pad
with an actionable error).

Evidence for: every binary intent the loop attempted is expressible as hex fragment +
repeat(byte, n) + tail; the tool expands runs itself, so the model never transcribes a
uniform run (the exact site of all six length failures) and run lengths become declared,
inspectable numbers. It is the only design that touches the broken-byte-plan layer that
kept every run clean. `ast.literal_eval` was measured and cannot be the mechanism: it
rejects concatenation, repetition and `bytes()` calls, so it covers none of the long-payload
intents.

Evidence against / risk: a new input schema the model must learn (schema-mismatch guard
exposure); a mistyped run length becomes a declared error rather than noise — an
improvement, but a new surface. Risk is medium.

Disposition: this change ships the encoding contract only (hex, safe normalization,
actionable errors). The composition grammar and its structural sanity checks are a
follow-up amendment after this change, not designed here.
