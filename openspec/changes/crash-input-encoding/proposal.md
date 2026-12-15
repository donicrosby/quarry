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
exited clean and the loop proved nothing. Encoding tolerance alone does not touch that
deeper layer: a payload can decode perfectly and still be a broken byte plan. This change
makes the encoding contract faithful so the loop stops wasting turns on decode failures,
lets the model declare runs and headers instead of transcribing them, and refuses a
structurally broken payload before it burns a run.

## What Changes

- Add a `hex` encoding to `write_target_input` alongside `text` and `base64`; an odd
  digit count is a precisely nameable error.
- Normalize `base64` safely before decoding: strip whitespace, code fences and characters
  that cannot occur in valid base64, and complete missing padding. Refuse content carrying
  a raw-byte signature instead of stripping it to bytes. Never insert, delete or substitute
  a data character to make content decode (no single-character repair). Hex normalization
  strips whitespace only. Measured to recover two of the ten failed payloads.
- Add a `parts` encoding: a binary payload declared as an ordered list of parts — a hex
  fragment, a repeated run (one byte by a declared count), or text — that the tool expands
  into the exact bytes before storage. The model declares a run's length once and never
  transcribes the run (the exact site of the six length failures). The vocabulary is fixed
  and validated by schema; the tool expands it, never evaluates an expression.
- Add a bounded, named list of structural sanity checks applied to the decoded or expanded
  bytes before storage: a non-canonical ELF ident, an ELF header shifted by a stray byte, a
  Mach-O or DER whose header contradicts the payload length. Each refusal names the field
  and the fix; the tool never repairs or guesses a byte.
- Make every decode and refusal actionable: name the likely cause and the fix (a lost
  character in a repeated run → declare the run in parts, or use hex/text; raw bytes sent as
  base64 → encode them or use text/hex; odd hex length → the digit count; a broken header →
  rebuild it or declare the payload in parts). Errors flow back through the loop's existing
  tool-failure feedback; the turn is not lost, nothing is stored, no run happens.
- The crash-input prompt names the four encodings and the choice rule (text for text, hex
  for short binary, parts for anything with runs or headers, base64 kept only for
  compatibility), shipped as new template versions.

### Non-goals

- No single-character repair of corrupted base64: it reached the stated intent for none of
  the six run-corrupted payloads and silently mutates bytes on a byte-fidelity tool.
- No size cap as the fix: the failure mode exists at every payload length.
- No expression language and no evaluation: `parts` is a fixed data vocabulary the tool
  expands, not a parser for expressions.
- No general format validator: the structural checks are a bounded, named list, not an
  open-ended "validate the format", and they refuse structural contradictions, not intent
  (a structurally valid ELF for another architecture passes).
- No repair of a broken header: a check is a refusal with a reason, never a guessed byte.
- No change to the propose→run→feedback loop, the crash oracle, the run cap, or quarantine.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `crash-input-proofs`: the write tool gains a faithful encoding contract — text/base64/hex
  decode to exact bytes, safe base64 normalization that never guesses a byte, and actionable
  decode errors that reach the model as tool feedback — a `parts` composition grammar the
  tool expands without evaluation, a bounded list of structural sanity checks that refuse a
  broken header before storage, and a crash-input prompt that names the encodings and the
  choice rule. Added requirements; the existing loop, crash-classification, proof and run-cap
  requirements are unchanged.

## Impact

- `src/quarry_tools/target_input_tool.py` — the encoding enum, normalization, the `parts`
  expansion and size gate, the structural checks, and the decode/refusal errors.
- `src/quarry_activities/crash_input.py` — the prompt version constant.
- `prompts/prove/crash_input.1.1.0.j2` and `prompts/prove/crash_input.1.2.0.j2` — new template
  versions (the shipped `1.0.0` is immutable).
- Tests: the write-tool unit tests and the crash-input turn tests.
- No dependency changes. No `AGENTS.md` change: the crash-input bullet describes the
  propose→run→feedback loop, which is unchanged; the encoding contract, the grammar and the
  checks are tool-level detail owned by the `crash-input-proofs` spec.

## Open questions

None. The composition grammar and its structural sanity checks are designed in this change
(see the design's grammar and check-list decisions).
