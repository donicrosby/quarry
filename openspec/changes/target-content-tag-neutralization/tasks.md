# Tasks

## 1. Spec authoring

- [x] 1.1 Repeat the tag search in `src/` and `prompts/` and account for every block-building site; record the census and the survey correction in design.md. Verify: design.md names every site and every non-site hit.
- [x] 1.2 Reproduce the early-close measurements on `main` (scrub, `_wrap_tool_result`, `build_prompt` with redact on/off, template evidence chunk, `affected_code_snippet`, near-miss non-match, idempotence, newline join). Verify: the measurements quoted in design.md reproduce.
- [x] 1.3 Author proposal.md, the spec delta (MODIFIED "Untrusted content is wrapped" + one ADDED requirement) and design.md. Verify: `openspec validate target-content-tag-neutralization --strict` names the change valid, no `✗`, no `would refuse`.
- [x] 1.4 Settle the design decisions from evidence (home, spellings, inert form, quoted block, chunk join, templates, `affected_code_snippet`, operator-brief alignment). Verify: each design.md Decision cites the line, measurement or quoted text that settled it.
- [x] 1.5 Prove the gate and the fold. Verify: `bash scripts/openspec-validate.sh` prints `openspec: OK`; a scratch-copy archive (clock pinned to UTC) folds the modified requirement exactly once with its existing scenario kept and the new requirement exactly once, and `validate --specs --strict` is clean.

## 2. Red proofs (one per site; each shows the early close on `main`)

- [ ] 2.1 Tool result: add a test in `tests/unit/test_agent_loop.py` wrapping a tool result that carries `</target_content>` plus trailing text via `_wrap_tool_result`. Red on `main`: the block closes after the first line and the trailing text stands outside (two closing tags). Verify: red on `main`, green after neutralization.
- [ ] 2.2 Evidence: add a test in `tests/unit/test_prompting.py` calling `build_prompt` with evidence carrying the tag, `redact=True` and `redact=False`. Red on `main`: both close early (two closing tags, 0 scrubber hits). Verify: red on `main`, green after.
- [ ] 2.3 Template evidence chunk: add a test in `tests/unit/test_build_prompt.py` rendering an evidence chunk carrying the tag through a chunk template. Red on `main`: the chunk closes the block early. Verify: red on `main`, green after; the shared chokepoint covers every chunk template.
- [ ] 2.4 Target-derived snippet: add a test in `tests/unit/test_build_prompt.py` supplying `affected_code_snippet` carrying the tag to the refute template. Red on `main`: the block closes early (three closing tags, 0 scrubber hits). Verify: red on `main`, green after.
- [ ] 2.5 HTTP body: add a test in `tests/unit/test_dynamic_http_activity.py` calling `scrub_and_wrap_body` with a body carrying the tag. Red on `main`: the block closes early. Verify: red on `main`, green after.
- [ ] 2.6 Sandbox streams: add a test in `tests/unit/test_sandbox_capture_scrub.py` for `scrub_and_wrap_output` and the inline stdout/stderr wraps carrying the tag. Red on `main`: each stream closes the block early. Verify: red on `main`, green after.
- [ ] 2.7 Fuzzer streams: add a test in `tests/unit/test_fuzz_activity.py` for the inline stdout/stderr wraps carrying the tag. Red on `main`: each stream closes the block early. Verify: red on `main`, green after.

## 3. Implementation

- [ ] 3.1 Add `neutralize_target_content_tags` to `quarry_models/redaction.py` (exact pair, case-insensitive, backslash-inert, idempotent). Verify: new unit tests in `tests/unit/test_redaction.py` cover the spellings list, near-miss pass-through, idempotence, and byte-identity for tag-free input.
- [ ] 3.2 Apply the rule at every wrap site (`loop`, `prompting`, `quarry_prompts` evidence chunks and `affected_code_snippet`, `dynamic_http`, `sandbox_exec` helper and inline, `fuzz` inline). Verify: every red proof in section 2 turns green; no site wraps raw text.
- [ ] 3.3 Tag-free byte-identity. Verify: `tests/golden/test_prompt_injection.py` and its fixture pass unchanged; prompt-hash assertions in `tests/unit/test_prompting.py` and `tests/unit/test_build_prompt.py` are unchanged for tag-free content.

## 4. Integration verification

- [ ] 4.1 Run the full gate suite on the whole `tests/unit`, `tests/golden` and `tests/integration` suites, not only the touched files. Verify: `ruff check`, `ruff format --check`, `pyright`, and the full pytest suites pass.

## Workflow follow-up

- Archive the change through the CLI after review (`validate <id> --strict`, then `archive <id> --yes`); `openspec/specs/` is CLI-written only.