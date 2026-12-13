# Design

## Context

See proposal.md — Why. The block is built at a small number of wrap sites; a search for
the tag in `src/` and `prompts/` finds them all (census below). The package direction
constrains where a shared rule can live: `quarry` is the core package; `quarry_models`
imports it; the activities and the prompt builder import both. Every wrap site already
imports `quarry_models.redaction`, so a rule placed there is reachable from every site
without a new dependency.

All measurements below were reproduced in the repository's own environment (`.venv`, no
model calls) against `main`'s `src/` and `prompts/` (this change edits only the change
directory). Line numbers are the tree this change was authored against.

### Census of block-building sites

A site is a place that puts target-controlled content inside `<target_content>…
</target_content>`. The search finds:

1. `src/quarry_models/loop.py:154-156` — `_wrap_tool_result`, called at line 984 after
   `scrub(output_text)` (line 982). Tool results.
2. `src/quarry_models/prompting.py:85-90` — `build_prompt`, the evidence block (line 88);
   evidence scrubbed only when `redact=True` (lines 76-79).
3. `src/quarry_prompts/build_prompt.py:147-159` — the chunk-scrub block (comment at 147,
   `raw_chunks` at 148, scrub loop 153-157, `render_vars` at 159): each `evidence_chunks`
   entry scrubbed, then handed to a template as a variable. Every other template variable
   passes through `render_vars` untouched — scrubbing covers only the chunks. 37 files
   wrap `evidence_chunks`; the in-block variable census below names what else they render.
4. `src/quarry_activities/dynamic_http.py:84-94` — `scrub_and_wrap_body`, an HTTP body.
5. `src/quarry_activities/sandbox_exec.py:95-103` (`scrub_and_wrap_output`) and
   `716-717` (inline stdout/stderr wraps).
6. `src/quarry_activities/fuzz.py:449-450` — inline fuzzer stdout/stderr wraps.
7. `affected_code_snippet` — a target-derived code-snippet variable wrapped by the
   calibrate / prove / validate / refute templates, each in its own block inside the
   template's developer part (e.g. `prompts/validate/refute.1.0.0.j2:85-90`).
   `quarry_prompts.build_prompt` scrubs only `evidence_chunks`, so this variable bypasses
   scrubbing. It is `None` everywhere today (`validation.py:192,201`, `calibrate.py:223`,
   `prove.py:117`; `validate.py:382,528` pass `claim.affected_code_snippet`), but the path
   is exercisable by supplying it.

Non-sites the search also hits (docstrings/comments, no block built):
`quarry_activities/sandbox.py:85`, `quarry_activities/validate.py:439`,
`quarry/schemas.py:2368`, and the module docstrings of the wrap files.

**Correction to the initial survey (finding).** The survey said "51 templates place the
chunks inside the tags; `prompts/_envelope/evidence.j2` is the shared part." In fact 51 is
the count of files containing the tag string; 37 files wrap `evidence_chunks`, and one of
the 37 is the unused partial `_envelope/evidence.j2` (no template includes it). The 36
rendered chunk templates are 22 hunt, 12 dynamic_validate and 2 recon. The other 14 files
carry the tag but wrap different variables (site 7 and the claim/session fields below) or
only mention the tag in prose (`_envelope/developer.j2`).

### In-block variable census at the chunk templates

The chunk templates render more than evidence chunks inside their blocks. A
sentinel-anchored census (blocks matched only inside each template's evidence part, so
prose mentions of the tag in system parts cannot fake a block) finds these in-block
variable classes, and every one is named and decided here.

**The classification rule.** A variable is *target-derived* when its value carries
target-controlled bytes: a repository path or name read statically from the target, or a
locator field whose schema contract is to transcribe a target path or symbol verbatim
(the target can force a tag spelling through such a field by naming a file or directory
accordingly; a faithful transcription carries it). It is *exercisable* when it renders on
a live scan path, or can be supplied directly — the same standard this change applies to
`affected_code_snippet`. Target-derived and exercisable → neutralized. Fixed first-party
vocabulary and model-authored judgment prose are not target-derived; they are named here
and excluded, consistent with the claim-field decision below (the model's output is
already never trusted).

**Hunt family (22 templates).** In-block: `scope`, the `entry_points` loop
(`ep.file`, `ep.function`, `ep.kind`), and the chunks
(`prompts/hunt/hunt.1.0.0.j2:81-90`, same shape in all 22).
- `scope` = `sub.root_paths[0]` or `sub.name`
  (`src/quarry_activities/emit_agent_tasks.py:120`); both come from the recon
  orchestrator's static read — a target directory name, or the manifest/root name
  (`recon_orchestrator.py:154-155,163`, manifest `name` at 95/108). No model in the
  channel. Renders on every hunt task (`hunt.py:290-300`). **Neutralize.**
- `entry_points` = the recon subsystem's structured answer transcribing target file
  paths and symbols (`recon_subsystem.py:193-200`; the contract is "file must be a path
  you actually read; function the real symbol", `prompts/recon/subsystem.1.0.0.j2:79-82`).
  `EntryPoint` carries free strings `repo`, `file`, `function` and `invocation: list[str]`;
  `kind` and `attacker_controlled_input` are `Literal`-validated fixed vocabularies
  (`quarry/schemas.py:1540-1556`). Renders on every hunt task whose recon mapped entry
  points. **Neutralize** the entry-point items' string fields (uniformly, including
  `kind`, where the rule is a no-op on validated values).
- Measured on `main`: a tag-bearing `entry_points` filename takes the rendered hunt
  prompt from 1 closing tag to 3, and the legitimate evidence chunk lands between the
  injected in-block close and the wrapper's close — outside the protected region. A
  tag-bearing `scope` does the same (3 closing tags, chunk outside).

**Recon subsystem template (1).** In-block: `assignment_name`, `root_paths`, `languages`
(`prompts/recon/subsystem.1.0.0.j2:69-74`), built at `recon_subsystem.py:145-157`.
- `assignment_name` = the assignment name: a target directory name
  (`recon_orchestrator.py:154`) or the manifest/root name (`package.json` `name`,
  `pyproject.toml` `name`, or the repo root name; 95/108/163). Target-derived, renders on
  every subsystem prompt. **Neutralize.**
- `root_paths` = `[sub_dir.name]` (target directory name, line 155) or `["."]`.
  Target-derived, renders on every subsystem prompt. **Neutralize.**
- `languages` = the orchestrator's detector output: values of the fixed
  `_MANIFEST_FILES` / `_SOURCE_SUFFIX_LANGUAGE` maps (`recon_orchestrator.py:19-52`) or
  the `"unknown"` fallback (190). The target selects which subset appears, not the bytes
  of the names. Fixed vocabulary. **Exclude**, named.
- Measured on `main`: a tag-bearing `assignment_name` gives 3 closing tags; a tag-bearing
  `root_paths` element gives 4 (the developer part renders the list twice, lines 49 and
  66, plus the in-block rendering and the wrapper); the chunk lands outside the protected
  region in both. Fixed-vocabulary renderings carry no tag (1 closing tag).

**Recon knowledge-base template (1).** In-block: `subsystem_names`, `languages`,
`vuln_classes` (`prompts/recon/knowledge_base.1.0.0.j2:74-79`), built at
`kb_recon.py:356-367`.
- `subsystem_names` = the architecture doc's subsystem names (`kb_recon.py:468`) — the
  same assignment names as above, target-derived. Renders on every knowledge-base recon
  prompt. **Neutralize.**
- `languages` = `doc.repo_languages` (`kb_recon.py:469`), the deduplicated union of the
  assignments' detector languages (`recon_synthesis.py:185-191,206`) — the same fixed
  vocabulary. **Exclude**, named.
- `vuln_classes` = the `VulnerabilityClass` enum values (`kb_recon.py:364`). First-party
  vocabulary. **Exclude**, named.
- Measured on `main`: a tag-bearing `subsystem_names` element gives 3 closing tags with
  the chunk outside the protected region; fixed-vocabulary renderings carry no tag.

**Dynamic_validate family (12 templates).** In-block: `vuln_class`, `affected_component`,
`hypothesis` (`prompts/dynamic_validate/dynamic_validate.1.0.0.j2:67-73`, same shape in
all 12), built from the candidate finding at `dynamic_validate.py:107-117`.
- `affected_component` = the finding's locator field ("file path and function/line",
  hunt output schema `prompts/hunt/hunt.1.0.0.j2:99`; `str | None`,
  `quarry/schemas.py:943`) — a model transcription of a target locator, the same class as
  `entry_points.file`. Exercisable by supplying it (the same standard as
  `affected_code_snippet`). **Neutralize.**
- `vuln_class` = `finding.vuln_class.value` (`dynamic_validate.py:108`), an enum value.
  Fixed vocabulary. **Exclude**, named.
- `hypothesis` = the finding's judgment sentence (`str`, `quarry/schemas.py:941`;
  "one sentence naming the source, the sink, and why the path is exploitable") —
  model-authored claim prose, the same class as the claim `description`/`title` fields
  excluded below (the trace template renders this same field as its claim `description`,
  `tracer.py:215`). **Exclude**, named; the residual is recorded under Risks.
- Measured on `main`: a tag-bearing `affected_component` gives 3 closing tags with the
  chunk outside the protected region. A tag-bearing `hypothesis` also closes the block
  early (3 closing tags) — the recorded residual of the excluded prose class.

**The unused partial.** `_envelope/evidence.j2` wraps only the chunks; no template
includes it. Covered by the chunk neutralization if it is ever used.

**Developer-part renderings, named.** The developer part of these templates renders the
same variables outside any block: hunt renders `scope` and the same `entry_points` list
(`hunt.1.0.0.j2:58-65`), the subsystem template renders `assignment_name`, `root_paths`,
`languages`, `responsibility` (lines 48-51, 66), the knowledge-base template renders
`subsystem_names`, `languages`, `vuln_classes` (lines 55-57), and dynamic_validate renders
`vuln_class`, `title`, `affected_component`, `hypothesis`, `target_summary`,
`prior_attempts_json` (lines 50-62). A stray closing tag there sits in the instruction
region, not inside the untrusted block; the developer part is joined before the evidence
part (`build_prompt.py:190-191`), so it precedes the block's opening tag and cannot end
the block. Neutralization acts on the variable values at the chokepoint before render, so
the developer-part renderings of the neutralized variables become inert as well — a side
effect of the single rule, not a second guarantee (measured: the tag-bearing hunt
filename appears twice live before, twice inert after). Variables rendered only in the
developer part — `recon_notes`, `domain_context`, `task_prompt` (hunt), `responsibility`
(subsystem), `title`, `target_summary`, `prior_attempts_json` (dynamic_validate) — are
model prose, first-party text or fixed hints; they are named here and not neutralized.
The trace template also renders an `entry_points` list in its developer part
(`tracer.py:195-216`); the chokepoint rule makes that rendering inert too (measured).

**The entry-point JSON list (live_recon).** `prompts/live_recon/live_recon.1.0.0.j2:56-59`
wraps `entry_points_json`, which is the same `EntryPoint` data projected to
`{repo, file, function, kind}` and serialized (`live_recon.py:184-192`). It carries the
same target bytes as the hunt `entry_points` — a tag-bearing filename closes this block
too (measured: 2 closing tags on `main`). Classifying it as model-generated while
neutralizing the identical data in hunt would be inconsistent, so it is **neutralized**
as well: the rule runs over the serialized JSON text at the chokepoint. The inert form
inside a JSON string literal is still valid JSON (`\/` is a legal escape) and the text
still round-trips the original filename (measured); the spelling the model reads in the
prompt is inert.

**Model-generated claim/session fields, named but not neutralized.** The claim blocks
print `description`, `file`, line and severity/vector fields (`title` rides in the
developer part), and the trace/exploit/live-recon/gapfill templates print
`attack_map_json`, `prior_steps_json`, coverage-ledger counts and class lists. These are
first-party or model-generated — judgment prose, session metadata (`AgentStep` carries
no raw tool output, `quarry/schemas.py:1729-1759`) or fixed vocabulary — not raw target
content, so they are outside this change's neutralization scope (the model's output is
already never trusted). They are accounted for here so no block-building site is left
unnamed. The one exception is `entry_points_json` above: it is a verbatim projection of
target-derived locator data, not model judgment.

## Goals / Non-Goals

**Goals:**
- Target-controlled content cannot end the untrusted block at any site that builds it.
- One shared rule, applied at every site; no site wraps raw text.
- Tag-free content byte-identical (prompts, hashes, golden files).
- Scrubbing stays; neutralization also runs when scrubbing is off.

**Non-Goals:**
- A random per-prompt delimiter (changes every prompt and golden file).
- Operator-brief documents (a separate unlanded effort; see Decisions).
- Model-generated claim/session prose and fixed first-party vocabulary (not
  target-derived; named in the census).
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
brief private copy stays in core; this change does not move it. Core importing the model
layer is not itself forbidden on `main`: `quarry/benchmark.py:30` imports
`quarry_models.panel` at module level, `quarry_models/__init__.py` is a six-line
docstring with no imports, and `quarry_models/redaction.py` imports only stdlib — core
could import the shared rule today without a cycle. The real constraint is the cycle
through model modules that import `quarry` back (`quarry_models/credibility.py:16-17`,
`quarry_models/prompting.py:19`, documented at `quarry/schemas.py:1050-1053`). The home
decision rests on the every-site-imports evidence above, not on that cycle.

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
neutralizing both the opening and the closing spelling, and is pinned at site level by
the tool-result red proof (task 2.1), which supplies both spellings.

### The join between evidence chunks: a newline always separates them

All 37 evidence-chunk files use the identical loop
`{% for chunk in evidence_chunks %}{{ chunk }}\n{% endfor %}` — a newline is emitted after
each chunk. Between any two chunks there is therefore a newline, so two chunks each
holding half of a closing tag cannot meet with nothing between them. Reproduced:
`"half </target_"` + `"content> tail"` renders as `</target_\ncontent>`, not a closing tag;
the only closing tag in the rendered block is the real wrapper's. Per-chunk neutralization
before render is sufficient; no post-join pass is needed.

### Templates do not change

Neutralization happens in `quarry_prompts.build_prompt` before render (alongside `scrub`),
so only the content that reaches a template changes. No template file is edited. This
covers the evidence chunks and the named target-derived variables alike: the rule acts on
the variable values, so every rendering of a neutralized variable — in-block and
developer-part — receives the inert form.

### In-block target-derived variables are neutralized at the same chokepoint

The census's neutralize decisions are carried out in `quarry_prompts.build_prompt`,
beside the chunk scrubbing, over a named list of variables: `scope`, `entry_points`
(each item's string fields, preserving the item's type — `EntryPoint` objects or their
dict form), `assignment_name`, `root_paths`, `subsystem_names`, `affected_component`, and
`entry_points_json`. The rule is applied only to string values (a `None` scope or
`affected_component` passes through untouched, and the template's `default` filter still
applies). Evidence: the per-family measurements in the census — each named variable
closes the block early on `main` when it carries the tag, and after the rule runs at the
chokepoint each rendered prompt has exactly one closing tag (the wrapper's), the
legitimate chunk stays inside the protected region, and tag-free renderings are
byte-identical (messages and part/evidence hashes).

Excluded by the same census, with evidence: `languages` (fixed detector maps),
`vuln_class`/`vuln_classes` (enum values), `ep.kind`/`attacker_controlled_input`
(`Literal`-validated; the uniform entry-point pass is a no-op on them), and `hypothesis`
(model-authored claim prose, the class the claim-field decision already excludes).
Applying the rule to the excluded classes would change nothing for legitimate values,
but the named list keeps the decision auditable: what is neutralized is exactly the
target-derived set.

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
  `affected_component` is the same shape (`str | None`), exercisable by supplying it.
- [Model-authored prose can quote tag-bearing target bytes] → `hypothesis` and the claim
  `description`/`title` fields are judgment prose, excluded as model-generated (measured:
  a tag-bearing `hypothesis` still closes the block early). The target cannot force a
  spelling into these fields through the channel's contract — they carry model judgment,
  not verbatim target bytes — and the model's output is already never trusted (typed
  validation, role allowlists, guards). This is the same residual class as the claim
  fields, named here rather than silently dropped; closing it would mean neutralizing
  model prose, a different decision than this lane's target-byte scope.
- [Developer-part renderings of neutralized variables become inert too] → A side effect
  of chokepoint neutralization, not a second guarantee; tag-free byte-identity is
  preserved (measured), and no template is edited. A stray closing tag in the developer
  part precedes the block's opening tag and cannot end the block.
- [Two copies of the rule (shared + operator-brief private)] → Aligned by decision; a
  later divergence is its own change, never a silent edit at a landing.
- [The backslash inert form could itself be read as a close by a lenient reader] → Same
  uncertainty class as near-misses; the reviewed operator-brief work accepted this form;
  it is idempotent and keeps the text readable. Inside `entry_points_json` the inert form
  is a legal JSON escape (`\/`), so the JSON stays valid and round-trips (measured).

## Migration Plan

No data migration; the change is prompt-construction only. Golden prompt files are
unchanged for tag-free content (asserted by a task). Rollback: revert the neutralization
call sites and the shared function; no schema or storage change is involved.