#!/usr/bin/env bash
# The one OpenSpec gate: validates every change in the store, strictly.
#
# Prints the validator's output and `openspec: OK`, exit 0, when the store is
# clean. Prints the output and `openspec: FAIL`, exit 1, when the validator
# exits nonzero or emits a warning or error line (a strict run can print a
# warning without moving its exit code on some CLI versions, so the text is
# checked too). Never skips: without npx it fails and says why.
#
# Copy to scripts/openspec-validate.sh, keep the executable bit, pin the version.
set -u

VERSION="${OPENSPEC_VERSION:-2.2.0}"
root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$root" || exit 1

if ! command -v npx >/dev/null 2>&1; then
  echo "openspec: FAIL (npx not found; run this gate where node exists)" >&2
  exit 1
fi

out="$(npx -y "@fission-ai/openspec@${VERSION}" validate --all --strict 2>&1)"
rc=$?
clean="$(printf '%s\n' "$out" | grep -v -E '^npm (notice|warn|error)')"

printf '%s\n' "$clean" | sed 's/^/openspec: /'
# Match the failure marks only; a broad `error` pattern false-fails on a change
# whose name merely contains the word.
if [ "$rc" -ne 0 ] || printf '%s\n' "$clean" | grep -q -E '⚠|\[WARNING\]|\[ERROR\]|has issues|✗|[1-9][0-9]* failed'; then
  echo "openspec: FAIL"
  exit 1
fi
echo "openspec: OK"
