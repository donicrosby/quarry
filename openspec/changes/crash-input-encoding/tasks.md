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

## 2. Verify the spec

- [x] 2.1 `validate crash-input-encoding --strict` → `Change 'crash-input-encoding' is
  valid`; `bash scripts/openspec-validate.sh` → `openspec: OK`; the fold proven in a
  scratch copy (every added requirement lands exactly once in `crash-input-proofs`, nothing
  else changed) — proof: the recorded validate and scratch-fold output

## 3. Build: the encoding contract

- [ ] 3.1 Write the failing tests: `text`, `base64` and `hex` each decode to exact bytes and
  an accepted payload is byte-identical with its sha256 recorded; a base64 payload with a
  trailing newline decodes; a fenced base64 payload decodes; a base64 payload missing one
  padding character is completed; a payload one character short in a uniform run is refused
  with the named cause and nothing stored (no repair); a raw-binary-as-base64 payload is
  refused with the named fix; an odd-length hex payload is refused with its digit count; a
  non-hex character is refused; an unknown encoding is refused; a decode error reaches the
  model as tool feedback with the turn surviving, nothing stored and no run; the rendered
  prompt lists the three encodings and the choice rule. Build the failure shapes inline
  (uniform runs of `A` and `/` at data lengths ≡ 1, 2, 3 mod 4; a raw-byte string with NUL
  and high-bit characters; trailing-newline, fenced and pad-slip base64; odd-length and
  non-hex strings), not the large captured bytes. Update the existing unknown-encoding test,
  which used `hex` as its example. Proof: the tests fail on the pre-change tree for the
  stated reasons.
- [ ] 3.2 Extend the `encoding` enum to `{text, base64, hex}` and implement the decode
  contract in the write tool: the raw-byte guard, safe base64 normalization (strip
  whitespace/fences/non-alphabet, complete padding, refuse remainder 1), whitespace-only hex
  normalization, and the actionable error texts from the design. Add `crash_input.1.1.0.j2`
  naming the three encodings and the choice rule, and move the turn's version constant to
  `1.1.0` (the shipped `1.0.0` file stays unchanged). Proof: 3.1's tests pass.
- [ ] 3.3 Whole-suite proof on the group's tip: all of `tests/unit` and `tests/golden`
  (`-n 4`), then all of `tests/integration` serially (`-n 0`), counts recorded;
  `pre-commit run --all-files` passes; the publication scan over the group's range is clean.

## 4. Review

- [ ] 4.1 Independent review of the encoding contract passes: the whole suites re-run
  independently on the group's tip, counts recorded, and `tasks.md` checked against the diff
  both ways.

## 5. Archive through the CLI

- [ ] 5.1 Archive on the landing branch: `validate crash-input-encoding --strict`, then
  `archive crash-input-encoding --yes` (clock pinned to UTC), and the store gate prints
  `openspec: OK` after the archive. Proof: the archive commit and the gate output; the pull
  request and merge carry the final proof, so this box stays open until the merge.
