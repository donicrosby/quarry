# Design

## Context

See proposal.md — Why. The block is built at a small number of wrap sites; a search for
the tag in `src/` and `prompts/` finds them all (census below). The package direction
constrains where a shared rule can live: `quarry` is the core package; `quarry_models`
imports it; the activities and the prompt builder import both. Every wrap site already
imports `quarry_models.redaction`, so a rule placed there is reachable from every site
without a new dependency.

All measurements below were reproduced on `main` in the repository's own environment
(`.venv`, no model calls). Line numbers are the tree this change was authored against.

### Census of block-building sites

A site is a place that puts target-controlled content inside `<target_content>…
</target_content>`. The search finds:

1. `src/quarry_models/loop.py:154-156` — `_wrap_tool_result`, called at line 984 after
   `scrub(output_text)` (line 982). Tool results.
2. `src/quarry_models/prompting.py:85-90` — `build_prompt`, the evidence block (line 88);
   evidence scrubbed only when `redact=True` (lines 76-79).
3. `src/quarry_prompts/build_prompt.py:148-159` — each `evidence_chunks` entry scrubbed,
   then handed to a template as a variable. 37 templates wrap `evidence_chunks`.
4. `src/quarry_activities/dynamic_http.py:84-94` — `scrub_and_wrap_body`, an HTTP body.
5. `src/quarry_activities/sandbox_exec.py:95-103` (`scrub_and_wrap_output`) and
   `716-717` (inline stdout/stderr wraps).
6. `src/quarry_activities/fuzz.py:449-450` — inline fuzzer stdout/stderr wraps.
7. `affected_code_snippet` — a target-derived code-snippet variable wrapped by the
   calibrate / prove / validate / refute templates. `quarry_prompts.build_prompt` scrubs
   only `evidence_chunks`, so this variable bypasses scrubbing. It is `None` everywhere
   today (`validation.py:192,201`, `calibrate.py:223`, `prove.py:117`; `validate.py:382,528`
   pass `claim.affected_code_snippet`), but the path is exercisable by supplying it.

Non-sites the search also hits (docstrings/comments, no block built):
`quarry_activities/sandbox.py:85`, `quarry_activities/validate.py:439`,
`quarry/schemas.py:2368`, and the module docstrings of the wrap files.

**Correction to the initial survey (finding).** The survey said "51 templates place the
chunks inside the tags; `prompts/_envelope/evidence.j2` is the shared part." In fact 51 is
the count of files containing the tag string; only 37 wrap `evidence_chunks`. No template
includes `_envelope/evidence.j2` — it is an unused partial. The other 14 files carry the
tag but wrap different variables (site 7 and the model-generated fields below) or only
mention the tag in prose (`_envelope/developer.j2`).

**Model-generated fields, named but not neutralized.** The claim blocks also print
`description`, `title`, `file`, severity/vector fields, and the trace/exploit/live-recon/
gapfill templates print `attack_map_json`, `prior_steps_json`, `entry_points_json`,
coverage-ledger counts. These are first-party or model-generated, not raw target content,
so they are outside this change's neutralization scope (the model's output is already
never trusted). They are accounted for here so no block-building site is left unnamed.

## Goals / Non-Goals

**Goals:**
- Target-controlled content cannot end the untrusted block at any site that builds it.
- One shared rule, applied at every site; no site wraps raw text.
- Tag-free content byte-identical (prompts, hashes, golden files).
- Scrubbing stays; neutralization also runs when scrubbing is off.

**Non-Goals:**
- A random per-prompt delimiter (changes every prompt and golden file).
- Operator-brief documents (a separate unlanded effort; see Decisions).
- Model-generated claim/session fields (not target content).
- Near-miss tag spellings (excluded by decision; stated, not built).
- Any template edit; any new dependency.

## Decisions

### Where the rule lives: `quarry_models.redaction`

Every wrap site already imports it — `loop.py:62`, `prompting.py:20`,
`quarry_prompts/build_prompt.py:15` (`from quarry_models.redaction import scrub`), and
`dynamic_http.py:45`, `sandbox_exec.py:58`, `fuzz.py:63`
(`from quarry_models.redaction import Scrubber`). So a function added to
`quarry_models/redaction.py` is importable at every site with no new dependency, and it
sits beside `scrub`, the existing single chokepoint for target content.

Alternative considered: the core `quarry` package. Rejected — the rule is prompt-
construction discipline, belongs next to `scrub`, and core builds no block. The operator-
brief private copy stays in core because core cannot import the model layer; this change
does not move it.

### The spellings made inert: exact pair, case-insensitive, both tags

The exact pair `<target_content>` and `</target_content>`, in any letter case, both the
opening and the closing spelling. Evidence:
- The measured hole is the exact pair: `scrub("</target_content>")` returns it unchanged,
  0 hits; `_wrap_tool_result` and `build_prompt` then close the block early (reproduced).
- Case-insensitive because a reader does not require the template's exact casing.
- Both opening and closing, so a quoted earlier block neither opens nor closes the real
  region (see below).

Near-miss spellings are EXCLUDED: `</target_content >`, `</ target_content>`,
`</Target-Content>`, `</targetcontent>`. Evidence and rationale:
- Reproduced: none of these matches the exact-pair case-insensitive rule.
- Whether a model honors such a spelling cannot be measured here (no model calls).
- The reviewed operator-brief rule (below) uses the same exact-pair list; aligning keeps
  one list across the product instead of a known disagreement.

This exclusion is stated in the spec ("The spellings made inert" scenario) and is a
recorded decision, not an open question. What stays true and is not built: those near-miss
spellings pass through unchanged.

### The inert form: backslash after the `<`, idempotent

`<target_content>` → `<\target_content>`; `</target_content>` → `<\/target_content>`.
This matches the reviewed operator-brief private rule exactly. Evidence — the unlanded
`quarry/operator_brief.py` carries:

```python
_TARGET_CONTENT_TAG = re.compile(r"<(/?)target_content>", re.IGNORECASE)

def _neutralize_target_content_tags(value: str) -> str:
    return _TARGET_CONTENT_TAG.sub(lambda match: f"<\\{match.group(1)}target_content>", value)
```

Idempotence (reproduced): the inert form no longer matches `<(/?)target_content>` because
of the backslash, so a second pass is a no-op. Alternatives rejected: a random delimiter
(changes every prompt/golden); truncating tagged content or instructing the model to
ignore a tag (the fix is where content is wrapped, not an instruction or a truncation).

### A tool result that quotes an earlier wrapped block

A tool result may quote a previously rendered prompt (e.g. `read_file` of a file holding
one). It then carries both `<target_content>` and `</target_content>`. Both are neutralized
to `<\target_content>` / `<\/target_content>`, so the quoted block neither opens nor closes
the real region; the model sees it as inert text inside the real block. This follows from
neutralizing both the opening and the closing spelling.

### The join between evidence chunks: a newline always separates them

All 37 evidence-chunk templates use the identical loop
`{% for chunk in evidence_chunks %}{{ chunk }}\n{% endfor %}` — a newline is emitted after
each chunk. Between any two chunks there is therefore a newline, so two chunks each
holding half of a closing tag cannot meet with nothing between them. Reproduced:
`"half </target_"` + `"content> tail"` renders as `</target_\ncontent>`, not a closing tag;
the only closing tag in the rendered block is the real wrapper's. Per-chunk neutralization
before render is sufficient; no post-join pass is needed.

### Templates do not change

Neutralization happens in `quarry_prompts.build_prompt` before render (alongside `scrub`),
so only the content that reaches a template changes. No template file is edited.

### `affected_code_snippet` is included as a site

It is target-derived (a code snippet from the target) and bypasses scrubbing because
`build_prompt` scrubs only `evidence_chunks`. Reproduced on `main`: supplying it directly
to `build_prompt` (refute template) yields 3 closing tags, the injected `SYSTEM:` line
after the first close, 0 scrubber hits. It is `None` in production today, so neutralizing
it is a no-op now but protects the path when a snippet is attached. Its red proof supplies
the variable directly. The model-generated claim/session variables are not target content
and are not neutralized (named in the census).

### Operator-brief documents stay out; the two lists agree

The unlanded operator-brief effort carries the private exact-pair rule quoted above, in
core. This change uses the same spellings and the same inert form, so the shared rule and
the private copy agree; no disagreement is introduced. This change does not touch that
branch. If the lists ever diverge when that work lands, the divergence is its own small
change (reviewed code is never changed at a landing). Whichever lands second rebases and
re-runs its gates, since that work also edits `build_prompt`.

## Risks / Trade-offs

- [Near-miss spellings remain live] → Stated in the spec; a model's honoring of them is
  not measurable here. Aligning with the operator-brief rule keeps one list; a future
  measurement can extend both together in one change.
- [`affected_code_snippet` is latent (`None` today)] → Neutralization is a production
  no-op now; the red proof supplies the variable directly so the path is still proven.
- [Two copies of the rule (shared + operator-brief private)] → Aligned by decision; a
  later divergence is its own change, never a silent edit at a landing.
- [The backslash inert form could itself be read as a close by a lenient reader] → Same
  uncertainty class as near-misses; the reviewed operator-brief work accepted this form;
  it is idempotent and keeps the text readable.

## Migration Plan

No data migration; the change is prompt-construction only. Golden prompt files are
unchanged for tag-free content (asserted by a task). Rollback: revert the neutralization
call sites and the shared function; no schema or storage change is involved.