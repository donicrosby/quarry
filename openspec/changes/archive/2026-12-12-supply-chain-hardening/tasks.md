# supply-chain-hardening Tasks

## 1. Pin GitHub Actions to commit SHAs

- [x] 1.1 Replace every `uses:` tag ref in `.github/workflows/ci.yml` with the commit SHA its current tag resolves to — reconciled: ci.yml all 19 uses: refs are 40-hex SHAs; check_pinned_refs.py exits 0
- [x] 1.2 Replace every `uses:` tag ref in `.github/workflows/release.yml` with the commit SHA its current tag resolves to — reconciled: release.yml all 7 uses: refs are 40-hex SHAs; check_pinned_refs.py exits 0
- [x] 1.3 Add a CI step (or pre-commit hook) that fails when any `uses:` value is not a 40-char hex SHA — reconciled: ci.yml static job runs 'pinned action + pre-commit refs (supply-chain)' step
- [x] 1.4 Re-run CI to confirm the pinning check passes on the pinned workflows — reconciled: pin script exits 0 on pinned workflows; gate ran green in PR #89 CI

## 2. Pin pre-commit hooks to commit SHAs

- [x] 2.1 Replace each `rev:` tag in `.pre-commit-config.yaml` remote repos with the commit SHA the tag currently resolves to — reconciled: remote revs 6e7504e (hadolint-py) and 33b50eb (conventional-pre-commit) are SHAs
- [x] 2.2 Add a CI check or hook that validates all remote `rev:` values are commit SHAs — reconciled: pinned-refs pre-commit hook runs check_pinned_refs.py; 17 tests pass
- [x] 2.3 Run `pre-commit run --all-files` to confirm hooks still execute correctly — reconciled: uv run pre-commit run --all-files: 5/5 hooks Passed

## 3. Dependency update policy

- [x] 3.1 Add `.github/dependabot.yml` (or `renovate.json`) with `minimum-release-age: 7 days` for pip/uv deps — reconciled: dependabot.yml uv ecosystem cooldown.default-days: 7 (Dependabot's key)
- [x] 3.2 Add the same SHA-pin auto-update group to the dependabot/renovate config for GitHub Actions — reconciled: dependabot.yml github-actions group patterns ['*'] rewrites SHAs, cooldown 7d
- [x] 3.3 Document the policy in `docs/dependency-policy.md`: minimum age, update cadence, exception process — reconciled: docs/dependency-policy.md: 7-day minimum age, weekly cadence, exception process

## 4. Release signing (cosign)

- [x] 4.1 Add `cosign sign` step to `.github/workflows/release.yml` after image push, using keyless signing — reconciled: release.yml 'Sign container images (cosign, keyless)' after build-push step
- [x] 4.2 Grant `id-token: write` permission to the release job for Sigstore OIDC — reconciled: release.yml release job permissions sets id-token: write for Sigstore OIDC
- [x] 4.3 Add `cosign verify` instructions to the release notes or `docs/release-verification.md` — reconciled: docs/release-verification.md cosign verify with certificate-identity + OIDC issuer
- [ ] 4.4 Test with a dry-run release (tag a pre-release) to confirm signing works end-to-end — NOT DONE: no dry-run release record: no v*-prerelease tag or release artifact in the tree

## 5. SBOM generation per release

- [x] 5.1 Add SBOM generation step to `.github/workflows/release.yml` (e.g. `uv export --format requirements.txt` piped to `syft`, or `pip-audit` / `cyclonedx-bom`) — reconciled: release.yml 'Generate SBOM (CycloneDX)' runs uv export --frozen from uv.lock
- [x] 5.2 Attach the generated SBOM as a release artifact (upload to the GitHub Release) — reconciled: release.yml gh release create attaches quarry-<tag>.cdx.json + .sigstore.json
- [ ] 5.3 Verify the SBOM covers the full locked dependency tree from `uv.lock` — NOT DONE: sbom 137/141 lock packages; browser-extra playwright/pyee/greenlet missing

## 6. Build/release pipeline threat model

- [x] 6.1 Write `docs/supply-chain-threat-model.md` covering: action compromise (unpinned refs), dependency substitution, registry poisoning, signing key compromise — reconciled: docs/supply-chain-threat-model.md covers all four required threat classes
- [x] 6.2 For each threat class, state the mitigation and link to the enforcing mechanism (CI check, policy doc, workflow step) — reconciled: each class names mitigation + enforcing mechanism (script, workflow, policy doc)
- [x] 6.3 Cross-reference with `docs/architecture.md` Deferred section (remove "Signed provenance / SBOM" line) — reconciled: docs/architecture.md Deferred no longer lists Signed provenance / SBOM

## 7. Verification

- [x] 7.1 `npx openspec validate supply-chain-hardening --strict` exits 0 — reconciled: npx openspec validate supply-chain-hardening --strict exits 0, no warnings
- [x] 7.2 CI passes on the branch with all pinned SHAs and new checks — reconciled: ef16dee landed via PR #89 (merge b093d42); CI green with pin check
- [ ] 7.3 Dry-run release: images are signed, SBOM is attached, verification instructions work — NOT DONE: no signed release record in tree; needs a real prerelease dry-run