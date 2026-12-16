# Tasks

A build's proof is the whole suites, never the files it touched: all of `tests/unit` and
`tests/golden` (`-n 4`), then all of `tests/integration` serially (`-n 0`), on the group's
tip, with the counts recorded; tests are written red-first; `pre-commit run --all-files`
passes on the tip; the publication scan over the group's range is clean. A box is ticked in
the commit that carries its work.

## 1. Author

- [x] 1.1 Change authored: proposal, design, tasks and the `crash-input-proofs` delta
  (added requirements for the encoding contract) — proof: the files exist under
  `openspec/changes/crash-input-encoding/`
- [x] 1.2 Composition grammar and structural sanity checks specified: the proposal, design,
  tasks and delta extended with the `parts` vocabulary, the bounded check list and the
  four-encoding choice rule — proof: the files under `openspec/changes/crash-input-encoding/`

## 2. Verify the spec

- [x] 2.1 `validate crash-input-encoding --strict` → `Change 'crash-input-encoding' is
  valid`; `bash scripts/openspec-validate.sh` → `openspec: OK`; the fold proven in a
  scratch copy (every added requirement lands exactly once in `crash-input-proofs`, nothing
  else changed) — proof: the recorded validate and scratch-fold output
- [x] 2.2 Re-validate after the grammar and checks extension: `validate crash-input-encoding
  --strict` → valid; `bash scripts/openspec-validate.sh` → `openspec: OK`; the fold proven in
  a scratch copy (every added requirement lands exactly once in `crash-input-proofs`, nothing
  else changed) — proof: the recorded validate and scratch-fold output

## 3. Build: the encoding contract

- [x] 3.1 Write the failing tests: `text`, `base64` and `hex` each decode to exact bytes and
  an accepted payload is byte-identical with its sha256 recorded; a base64 payload with a
  trailing newline decodes; a fenced base64 payload decodes; a base64 payload missing one
  padding character is completed; a payload one character short in a uniform run is refused
  with the named cause and nothing stored (no repair); a raw-binary-as-base64 payload is
  refused with the named fix; an odd-length hex payload is refused with its digit count; a
  non-hex character is refused; an unknown encoding is refused; a decode error reaches the
  model as tool feedback with the turn surviving, nothing stored and no run; the rendered
  `1.1.0` prompt lists `text`, `base64`, `hex` and the choice rule. Build the failure shapes
  inline (uniform runs of `A` and `/` at data lengths ≡ 1, 2, 3 mod 4; a raw-byte string with
  NUL and high-bit characters; trailing-newline, fenced and pad-slip base64; odd-length and
  non-hex strings), not the large captured bytes. Update the existing unknown-encoding test,
  which used `hex` as its example. Proof: the tests fail on the pre-change tree for the
  stated reasons.
- [x] 3.2 Extend the `encoding` enum to `{text, base64, hex}` and implement the decode
  contract in the write tool: the raw-byte guard, safe base64 normalization (strip
  whitespace/fences/non-alphabet, complete padding, refuse remainder 1), whitespace-only hex
  normalization, and the actionable error texts from the design. Add `crash_input.1.1.0.j2`
  naming `text`, `base64`, `hex` and the choice rule (the grammar build adds `parts` in
  `1.2.0`), and move the turn's version constant to `1.1.0` (the shipped `1.0.0` file stays
  unchanged). Proof: 3.1's tests pass.
- [x] 3.3 Whole-suite proof on the group's tip: all of `tests/unit` and `tests/golden`
  (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts recorded;
  `pre-commit run --all-files` passes; the publication scan over the group's range is clean.

## 4. Build: the composition grammar

- [x] 4.1 Write the failing tests: a three-part declaration (hex fragment + repeat + text
  tail) expands to the exact bytes with sha256 recorded and the stored artifact byte-identical
  to the expansion; a uniform run is stored exactly from a declared count (the model never
  transcribes it); an unknown part kind is refused before anything is stored; a repeat of
  count zero is refused naming the count; a repeat byte outside 0–255 is refused; an empty
  parts list is refused; a hex fragment with an odd digit count or a non-hex character is
  refused naming the part; a declaration whose expanded size exceeds the cap is refused naming
  the cap and the declared size, without allocating the payload. Proof: the tests fail on the
  pre-grammar tree for the stated reasons.
- [x] 4.2 Add `parts` to the encoding enum and implement the expansion in the write tool: the
  three-kind vocabulary (`hex`, `repeat`, `text`) validated by schema and runtime, the
  arithmetic pre-allocation size gate against `quarantine_max_target_input_bytes`,
  concatenation in declared order, and byte-identical storage with sha256. Ship
  `crash_input.1.2.0.j2` naming `text`, `base64`, `hex`, `parts` and the choice rule (text for
  text, hex for short binary, parts for runs or headers, base64 for compatibility) with a
  parts example, and move the turn's version constant to `1.2.0` (`1.0.0` and `1.1.0` stay
  unchanged). Update the run-slip and unknown-encoding error texts to point at `parts`.
  Proof: 4.1's tests pass.
- [ ] 4.3 Whole-suite proof on the group's tip: all of `tests/unit` and `tests/golden`
  (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts recorded;
  `pre-commit run --all-files` passes; the publication scan over the group's range is clean.
  - Grammar-only commit runs ruff, pyright, prompt-lint and the touched test files; the
    whole suites run once at the chain tip on the chain's proof card.

## 5. Build: the structural sanity checks

- [x] 5.1 Write the failing tests: the measured broken ELF head (extra ident pad byte,
  `e_type` reads 768) is refused naming `e_type` and the shift with nothing stored; a
  canonical ELF core header passes and stores byte-identical; each bounded check (`elf-ident`,
  `elf-pad`, `elf-type`, `elf-ehsize`, `elf-tables`, `macho-commands`, `macho-fat`,
  `der-length`) refuses its contradiction naming the field and the fix; a payload matching no
  known signature is stored unchecked; a structurally valid ELF of another architecture passes
  (the checks refuse structure, not intent); no check repairs a byte. Proof: the tests fail on
  the pre-checks tree for the stated reasons.
- [x] 5.2 Implement the bounded check list in the write tool, applied to the decoded or
  expanded bytes of any encoding before storage: magic-keyed dispatch, each refusal names the
  field and the fix, nothing stored, never a guessed byte. Proof: 5.1's tests pass.
- [ ] 5.3 Whole-suite proof on the group's tip: all of `tests/unit` and `tests/golden`
  (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts recorded;
  `pre-commit run --all-files` passes; the publication scan over the group's range is clean.
  - Checks-only commit runs ruff, pyright, vulture and the touched and importing test files;
    the whole suites run once at the chain tip on the chain's proof card.

## 6. Review

- [ ] 6.1 Independent review of the encoding contract passes: the whole suites re-run
  independently on the group's tip, counts recorded, and `tasks.md` checked against the diff
  both ways.
- [ ] 6.2 Independent review of the composition grammar passes: the whole suites re-run
  independently on the group's tip, counts recorded, and `tasks.md` checked against the diff
  both ways.
- [ ] 6.3 Independent review of the structural sanity checks passes: the whole suites re-run
  independently on the group's tip, counts recorded, and `tasks.md` checked against the diff
  both ways.

## 7. Archive through the CLI

- [ ] 7.1 Archive on the landing branch: `validate crash-input-encoding --strict`, then
  `archive crash-input-encoding --yes` (clock pinned to UTC), and the store gate prints
  `openspec: OK` after the archive. Proof: the archive commit and the gate output; the pull
  request and merge carry the final proof, so this box stays open until the merge.
