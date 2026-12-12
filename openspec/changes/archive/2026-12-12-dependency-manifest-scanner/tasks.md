# Tasks: dependency-manifest-scanner

## 1. Spec delta
- [x] 1.1 Add spec delta under `specs/dependency-manifest-scanning/spec.md` with 8 requirements and 16 scenarios
- [x] 1.2 `npx openspec validate dependency-manifest-scanner --strict` passes

## 2. Schema
- [x] 2.1 Add `SUPPLY_CHAIN = "supply_chain"` to `VulnerabilityClass` enum in `src/quarry/schemas.py` (RED: test that `VulnerabilityClass("supply_chain")` succeeds) — reconciled: schemas.py:117 SUPPLY_CHAIN="supply_chain"; VulnerabilityClass("supply_chain") resolves; inventory test passes
- [x] 2.2 Add `typosquat_patterns: list[str]` config key with default empty list to `quarry.config` (RED: test that default is empty) — reconciled: config.py:78 typosquat_patterns default_factory=list; test_settings_default_typosquat_patterns_empty passes

## 3. Manifest parsers (no model calls)
- [x] 3.1 `parse_requirements_txt(path) -> list[Dependency]` — parse pip-style version specifiers, detect unpinned and git/URL sources (RED: test with `requests>=2.0` and `git+https://...`) — reconciled: dependency_risk.py parse_requirements_txt; test_requirements_txt_unpinned_and_git passes
- [x] 3.2 `parse_pyproject_toml(path) -> list[Dependency]` — parse `[project] dependencies` and `[tool.poetry.dependencies]`, detect unpinned and git/URL sources (RED: test with `flask = "*"` and git dep) — reconciled: dependency_risk.py parse_pyproject_toml; test_pyproject_toml_project_and_poetry passes
- [x] 3.3 `parse_package_json(path) -> list[Dependency]` — parse `dependencies`/`devDependencies`, detect git/URL sources, extract `scripts` block (RED: test with `"dep": "git+..."` and postinstall script) — reconciled: dependency_risk.py parse_package_json + _scripts; test_package_json_sources_and_scripts passes
- [x] 3.4 `parse_cargo_toml(path) -> list[Dependency]` — parse `[dependencies]` table, detect git sources and unpinned versions (RED: test with `dep = { git = "..." }` and `dep = "*"`) — reconciled: dependency_risk.py parse_cargo_toml; test_cargo_toml_git_and_wildcard passes
- [x] 3.5 `parse_go_mod(path) -> list[Dependency]` — parse `require` block, resolve `replace` directives so replaced sources keep their source kind, and detect unpinned versions and git/URL sources (RED: test with unpinned version and a git replace) — reconciled: dependency_risk.py parse_go_mod; test_go_mod_require_and_replace passes

## 4. Risk checks (deterministic, per-dependency)
- [x] 4.1 `check_unpinned_version(dep) -> CandidateFinding | None` — flag lower-bound-only (`>=`, `>`), wildcard, `latest`, absent version with severity HIGH (RED→GREEN) — reconciled: check_unpinned_version; test_unpinned_specifiers_flagged_high (7 cases) passes
- [x] 4.2 `check_git_url_dep(dep) -> CandidateFinding | None` — flag git+https, git+ssh, direct URL sources with severity HIGH (RED→GREEN) — reconciled: check_git_url_dep; test_git_and_url_sources_flagged_registry_not passes
- [x] 4.3 `check_typosquat(dep, patterns) -> CandidateFinding | None` — match dep name against configurable pattern list, severity MEDIUM; no-op when patterns is empty (RED→GREEN) — reconciled: check_typosquat; test_typosquat_matches_substring_and_empty_is_noop passes
- [x] 4.4 `check_npm_install_scripts(dep, scripts) -> CandidateFinding | None` — flag preinstall/postinstall presence in npm scripts with severity MEDIUM (RED→GREEN) — reconciled: check_npm_install_scripts; test_install_hooks_flagged_others_not passes
- [x] 4.5 `check_curl_pipe_sh(scripts) -> CandidateFinding | None` — detect `curl|sh` and `wget|sh` patterns in script values with severity CRITICAL (RED→GREEN) — reconciled: check_curl_pipe_sh; test_curl_pipe_sh_critical_and_benign passes

## 5. Activity wiring
- [x] 5.1 Create `src/quarry_activities/dependency_risk.py` with `@activity.defn(name="dependency-risk-scanner")` entry point (auto-discovered via `discover_activities()`) — reconciled: dependency_risk.py:674 @activity.defn(name="dependency-risk-scanner"); test_activity_is_registered passes
- [x] 5.2 Activity accepts `repo_root: Path | str` and `config_json: str | None` (for typosquat patterns), returns `list[CandidateFinding]` — reconciled: dependency_risk.py:675 repo_root: Path | str, config_json: str | None -> list[CandidateFinding]
- [x] 5.3 Wire activity into the workflow as a pre-recon activity dispatched within the existing stage sequence (after clone/snapshot, before `recon-orchestrator`); no new canonical stage — `COMPLETED_STAGE_ORDER` stays as pinned by scan-orchestration — reconciled: run_scan.py:736 SUPPLY_CHAIN gate after SNAPSHOT before RECON; COMPLETED_STAGE_ORDER unchanged

## 6. Verification
- [x] 6.1 Unit tests green for all 5 parsers, all 5 risk checks, and activity wiring (ruff/pyright/pytest) — reconciled: 31 passed (unit + golden); ruff check/format clean; pyright 0 errors
- [x] 6.2 Golden-file test: fixture repo with `requests>=2.0` (unpinned → HIGH), a git+https dep with no version specifier (unpinned HIGH + git/URL HIGH), and a package.json postinstall script (MEDIUM) produces exactly 4 CandidateFindings with correct severities — reconciled: test_fixture_produces_exactly_the_pinned_finding_set passes: 4 findings, 3 HIGH 1 MEDIUM
- [x] 6.3 Empty-repo test: scanner on a repo with no manifest files returns empty list (not an error) — reconciled: test_empty_repo_returns_empty_list passes
- [x] 6.4 Determinism test: two consecutive runs on identical manifests produce identical findings — reconciled: test_determinism_identical_runs passes
- [x] 6.5 Guard test: with model-client construction and network calls patched to raise, the scanner still completes and returns findings (covers the no-model and no-network SHALLs) — reconciled: test_no_model_client_and_no_network passes: model factory + sockets patched to raise

## 7. Landing
- [x] 7.1 Conventional commit, push, CI green — reconciled: 55d9c2f feat(supply-chain) on origin/main, landed via PR #82 (merge bf21e55)
- [x] 7.2 `openspec archive dependency-manifest-scanner --yes` — pending: performed by the close-out landing — archived through the CLI in this landing
