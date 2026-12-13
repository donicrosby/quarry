# Tasks

## 1. Spec and evidence (landed with the spec commit)

- [x] 1.1 Author the change through the pinned CLI (`openspec new change
  warnings-are-errors`; each artifact at the path its `instructions` returns).
  Proof: `validate warnings-are-errors --strict` prints the change valid, with
  no `✗` and no `would refuse`.
- [x] 1.2 Confirm the home: `quality-and-testing` carries five requirements;
  "CI gate commands" names the gates but no warning policy; the delta adds
  exactly one requirement and restates none. Proof: design.md §Context cites
  the spec lines.
- [x] 1.3 Census and settlements: the local sample census (one unit file, one
  integration file, the browser files, every warning shown); the anyio
  question settled (4.15.0 the first release that stops importing the
  deprecated name; zero plugin uses; unloading chosen); the pytest-asyncio
  config-time warning and its behavior-preserving fix; the sandbox
  dynamic-import warning, its retry-hang mechanism and the preload fix proven
  in a scratch copy; the deliberate multipart-warning collision; the three
  outside-pytest steps clean under `PYTHONWARNINGS=error`. Proof: design.md
  §Measured evidence records the figures and methods; the runs and fetched
  sources are in the evidence bundle; the review re-runs them.
- [x] 1.4 Prove the fold in one scratch copy outside the worktree (clock pinned
  to UTC): archive with the pinned CLI, then `validate --specs --strict`
  clean; the new requirement appears exactly once in `quality-and-testing`,
  nothing else changed. Proof: the fold rehearsal logged in the evidence
  bundle; the review repeats it.
- [x] 1.5 Gate and publication scan: `bash scripts/openspec-validate.sh` prints
  `openspec: OK`; the range scan against `origin/main` is clean; the diff holds
  only the change directory; every commit carries the repository identity.
  Proof: gate and scan output in the evidence bundle.

## 2. Red proofs (build; each proof is its own task; red on main first)

- [x] 2.1 Warning-test red proof: the subprocess behavioral test in
  `tests/unit/test_warnings_policy.py` — a generated test raising
  `UserWarning`, run under the repo configuration with `-n 0`, must exit
  nonzero naming the warning. Red on main: today's `filterwarnings` errors
  only `ResourceWarning`, so the generated test passes (exit 0). Proof: both
  runs recorded.
- [x] 2.2 Config policy red: the policy assertions `filterwarnings ==
  ["error"]` and `asyncio_default_fixture_loop_scope == "function"` fail on
  main (`["error::ResourceWarning"]`, unset). Proof: pytest red on main, green
  after 3.1.
- [x] 2.3 Plugin policy red: the policy assertion that the anyio pytest plugin
  is unregistered fails on main (auto-loaded via its `pytest11` entry point).
  Proof: pytest red on main, green after 3.1.
- [x] 2.4 Workflow policy red: the policy assertion that the three named steps
  set `PYTHONWARNINGS=error` fails on main (no step sets it). Proof: pytest red
  on main, green after 3.4.
- [x] 2.5 Sandbox e2e red: run `tests/integration/test_e2e_temporal.py` under
  the policy overrides (`-o filterwarnings=error
  -o asyncio_default_fixture_loop_scope=function -p no:anyio`) before the
  preload, bounded with `-o timeout=90`: the first test hangs to pytest-timeout
  and the activation log names the `quarry_models.credibility` dynamic-import
  warning as the retryable failure (design.md §Measured evidence 4). Proof: the
  bounded red run recorded; green after 3.2. The spec author measured both
  sides; the build re-runs them.
- [x] 2.6 Multipart round-trip red:
  `test_multipart_ignores_body_when_populated` under the policy overrides fails
  on the activity's re-validation emission (`dynamic_http.py:214` →
  `schemas.py:2065`). Proof: the red run recorded; green after 3.3.

## 3. Implementation (build)

- [x] 3.1 `pyproject.toml`: `filterwarnings = ["error"]`; `addopts = "-n auto
  -p no:anyio"`; `asyncio_default_fixture_loop_scope = "function"`
  (design.md D1–D3). Proof: 2.1–2.3 green; the sample files run with zero
  warnings under the configuration alone.
- [x] 3.2 `src/quarry_workflows/__init__.py`: the commented preload
  `import quarry_models.credibility` at its sorted position in the import
  block, with the module-level explicit reference
  `_ = quarry_models.credibility` (design.md D4; no ignore comment in any
  tool's syntax). Proof: 2.5 green — the whole e2e file under the policy;
  pyright, ruff check, ruff format --check and vulture clean (D4's probes).
- [x] 3.3 `tests/unit/test_http_forging.py`: assert the re-validation emission
  (a second `pytest.warns` around the activity round-trip in
  `test_multipart_ignores_body_when_populated`, design.md D5). Proof: 2.6
  green; the file green under the policy.
- [x] 3.4 `.github/workflows/ci.yml`: `PYTHONWARNINGS=error` on the three named
  steps; update the stale comment naming ResourceWarning-as-error (line 142).
  Proof: 2.4 green; the three steps exit 0 locally under the env var.
- [x] 3.5 `tests/unit/test_warnings_policy.py` complete: the config assertions,
  the live plugin assertion, the anyio-importable assertion, the filter-shape
  assertion (no ignore; any exception filter targeted, with its upstream-issue
  comment), the workflow classification check, the subprocess behavioral proof
  (design.md D7). Proof: 2.1–2.4 green; the file green in the full suite.
- [x] 3.6 Fix at source every other first-party warning the full-suite census
  surfaces (the guard hid during-test warnings from summary censuses; the run
  under the policy enumerates them). Proof: the census list closed, each fix
  named; no ignore added.
- [x] 3.7 No dependency change: `uv.lock` untouched. Proof:
  `git diff origin/main -- uv.lock` empty.

## 4. Whole-suite proof (build)

- [x] 4.1 The whole `tests/unit` and `tests/golden` suites green with an empty
  warnings summary; counts recorded. Proof: the full-suite output.
- [x] 4.2 The whole `tests/integration` suite green (serial, `-n 0`) with an
  empty warnings summary; counts recorded. Proof: the full-suite output.
- [x] 4.3 The browser files green with empty warnings summaries:
  `test_browser_login_resolver.py` and the real-browser e2e pair with the
  pinned Chromium (`QUARRY_BROWSER_TESTS=1`); counts recorded. Proof: the
  suite outputs.
- [x] 4.4 The CI-equivalent battery: `uv lock --check`, ruff check, ruff format
  --check, pyright, vulture (min-confidence 60 with the ci allowlist),
  `pre-commit run --all-files`, `bash scripts/openspec-validate.sh`
  (`openspec: OK`), the range scan clean, the repository identity on every
  commit. Proof: the outputs recorded.

- Note: environment failures, if any, are judged against a baseline run on
  `main` name for name per the repository convention; the branch changes
  neither the failing files nor the sandbox.

## 5. Review

- [x] 5.1 Spec review: the change reviewed against the brief — citations,
  scenarios and their fail-closed twins, the decisions, the anyio evidence,
  the outside-pytest step list, the home, the ticks, the branch proofs. Proof:
  the review outcome.
- [x] 5.2 Build review: conformance of the built change to the delta, the whole
  suites re-run by the reviewer. Proof: the review outcome.

Review record: the spec review required changes; the spec was fixed and an independent second review passed. The build review passed on the first review, with the whole suites re-run by the reviewer and an empty warnings summary in each.

## 6. Landing

- [x] 6.1 The full gate battery on the assembled tree; the whole suites green
  with empty warnings summaries on the exact tip. Proof: the gate output.

  Proof: unit and golden 3399 passed / 8 skipped; integration 370 passed / 23 skipped; no warnings summary in either; store, pre-commit, publication scan and identity green. The suites ran on the commit before the one that ticked this box; the source and test trees of the two are identical.
- [ ] 6.2 The instruction-file row (design.md §Migration Plan) applied under
  the approval flow for instruction files, or named under Deviations. Proof:
  the commit, or the deviation note.

  Open for now (6.2): the row is named by the build and in the pull request body; it is applied only under the instruction-file approval.
- [x] 6.3 Close through the CLI: `validate warnings-are-errors --strict`, then
  `archive warnings-are-errors --yes` (clock pinned to UTC); the store gate
  prints `openspec: OK`; the new requirement appears exactly once under
  `openspec/specs/quality-and-testing/`. Proof: the archive line and the gate
  output.
- [ ] 6.4 The pull request, CI green on the exact head, the merge on the
  approval word, the tree check, the shared checkout fast-forwarded. Proof:
  the pull request and run records.

  Open for now (6.4): its proof is the pull request and the merge, which cannot exist before this file is frozen.
- [ ] 6.5 Lane branch cleanup: bundle first (sha256 and log beside it), delete
  only branches provably landed. Proof: the bundle and log.

  Open for now (6.5): it follows the merge; branches are bundled and deleted only after it.
