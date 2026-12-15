# Design

## Context

The prove loop proposes crash inputs through `write_target_input`, which today accepts
`text` (UTF-8) and `base64` (a strict `validate=True` decode) and stores the bytes as a
quarantined artifact. A live run showed two failure layers. At the encoding layer, ten
payloads failed to decode: six lost one character inside a uniform base64 run (the one
length that cannot decode), one sent raw bytes under `base64`, one carried a trailing
newline, and one had a padding slip. At the byte-plan layer, every accepted binary payload
decoded to a structurally invalid ELF, so every run exited clean. This change addresses the
encoding layer; the byte-plan layer is the composition-grammar amendment (Open questions).

The tool already refuses cleanly: a decode error is a `ValueError` that the agent loop
catches and feeds back as the tool result, so the turn survives, nothing is stored, and no
run happens. That feedback path is kept unchanged.

## Goals / Non-Goals

Goals:
- A faithful encoding contract: `text`, `base64` and `hex` each decode to exact bytes.
- Safe base64 normalization that recovers the unambiguous corruptions and never guesses a byte.
- Actionable decode errors that name cause and fix and reach the model.
- The prompt tells the model which encoding to use.

Non-Goals:
- Single-character repair, a size cap as the fix, or any change to the loop, crash oracle,
  run cap, or quarantine.
- The composition grammar and structural sanity checks (a follow-up amendment).

## Decisions

### The encoding enum gains `hex`; the input shape is unchanged

`write_target_input` keeps its `{encoding, content}` input and extends the `encoding` enum
from `{text, base64}` to `{text, base64, hex}`. Alternative considered: separate fields per
encoding (e.g. a `hex_content` field). Rejected: it forks the contract and the prompt, and
the enum already expresses "which encoding is this content in." Adding a member is the
smallest additive change and keeps one decode dispatch.

### Normalization lives in the tool, not the prompt

The decode path in `WriteTargetInputTool.run` normalizes before decoding; the prompt only
guides the encoding choice. The tool is the byte-fidelity chokepoint, so normalization must
be deterministic and testable at the tool seam, not dependent on the model following prompt
instructions. Alternative considered: instructing the model to emit clean base64. Rejected:
the measurement shows models cannot reliably transcribe long uniform runs, so prompt
guidance alone does not remove the failure.

### Base64 normalization: refuse raw bytes, strip the unambiguous, complete padding, never repair

The decode order is:
1. Raw-byte guard. If the content carries a non-ASCII character or a control character other
   than whitespace, refuse with the raw-bytes error. Base64 is ASCII printable plus
   whitespace, so this signature marks raw bytes sent under the wrong encoding; stripping
   them would silently store garbage (measured: the raw-byte payload strips to three bytes
   that match nothing).
2. Strip whitespace, code fences and any remaining character outside the base64 alphabet.
3. Complete padding from the data length (remainder 2 → `==`, remainder 3 → `=`). A
   remainder of 1 is the undecodable length and is refused with the lost-character error.
4. Decode with `validate=True`.

Measured over the ten failed payloads, this recovers exactly two (the trailing-newline
payload and the padding-slip payload) and refuses the rest with a named cause. It performs
no single-character insert/delete/substitute: the six run-corrupted payloads are refused,
not repaired, because a repair reached the stated intent for none of them and would mutate
bytes on a byte-fidelity tool. Hex normalization strips whitespace only; a non-hex,
non-whitespace character is refused, not stripped.

### The exact error texts

Short, actionable, no process vocabulary; `{...}` are runtime substitutions:
- Unknown encoding: `encoding must be one of ['base64', 'hex', 'text'], got {encoding!r}; nothing was stored`
- Raw bytes as base64: `content looks like raw bytes, not base64; encode them, or use encoding 'text' or 'hex'; nothing was stored`
- Lost character (base64 data length ≡ 1 mod 4): `base64 length cannot decode (1 more than a multiple of 4); a character was likely lost in a repeated run — use shorter chunks, or encoding 'hex' or 'text'; nothing was stored`
- Odd hex length: `hex content has {n} digits, an odd number; each byte needs two hex digits; nothing was stored`
- Non-hex character: `content is not valid hex (character {ch!r} is not a hex digit); use only 0-9 and a-f; nothing was stored`
- Base64 still invalid after normalization: `content is not valid base64 ({exc}); nothing was stored and no run result exists for it`

These are tool error strings, not prompt text, so they stay in the tool and do not trip the
prompt lint. They reach the model through the loop's existing tool-failure feedback.

### The prompt ships as a new template version

The encoding guidance changes the rendered prompt, so it ships as `crash_input.1.1.0.j2`
and the turn's version constant moves to `1.1.0`; the shipped `1.0.0` file is immutable.
The guidance names the three encodings and the choice rule: text for text, hex for short
binary, base64 only for long binary. Alternative considered: editing `1.0.0` in place.
Rejected: the prompt-registry capability requires a new version file for any behavior change.

### Tests build the failure shapes, not the large captured bytes

The ten captured payloads include a 14 KB uniform run, too large to inline. Tests construct
the shapes that carry the failure: uniform runs of `A` and `/` at data lengths ≡ 1, 2, 3
(mod 4); a raw-byte string with NUL and high-bit characters; a valid base64 payload with a
trailing newline; a fenced base64 payload; a base64 payload missing one padding character;
an odd-length hex string; and a hex string with a non-hex character. Each shape is small and
reproducible offline, and each maps to a scenario. The positive cases assert byte-identity
against the known decoded content; the refusal cases assert the named cause/fix and that
nothing is stored.

## Risks / Trade-offs

- The raw-byte guard refuses any non-ASCII content, including a hypothetical base64 wrapped
  in non-ASCII punctuation. Refusing is safe (the model re-emits clean base64 or uses
  hex/text); no such case occurred in the measured run. Trade-off accepted for byte fidelity.
- Normalization changes which payloads decode: a stray-newline or padding-slip payload that
  was refused before now decodes. This is the intended recovery and is byte-exact; the
  existing "undecodable input is refused" behavior still holds for content that does not
  decode after normalization.
- The choice rule steers the model toward hex for short binary, but the model may still emit
  long uniform base64 runs; those are refused with an actionable error rather than repaired.
  The composition-grammar amendment is what removes the run-transcription burden entirely.

## Migration Plan

Additive. The `hex` enum member and normalization extend the existing tool; `text` and valid
`base64` behave as before. The new prompt version is rendered by the turn; the old template
file remains for provenance. No data migration, no dependency change. Rollback is reverting
the tool, the version constant and the new template file.

## Open Questions

- Composition grammar with structural sanity checks: decided, deferred to a follow-up
  amendment after this change. The structural sanity check (refuse a non-canonical ELF ident
  pad with an actionable error) is part of that amendment's deliverable, not this change's.
  The proposal's open-questions section carries the evidence for and against.
