#!/usr/bin/env bash
# Secret scan of the full git history of the repository (docs/DECISIONS.md
# «Secret scan»), with gitleaks at the version and module hashes pinned in
# tools/go.mod and tools/go.sum, configured by .gitleaks.toml.
#
#   scripts/check-secrets.sh [REPO_DIR]
#
# Before the scan a self-test commits a fake GitHub token, generated at run
# time, to a temporary repository as a Go test file and requires gitleaks to
# report it: a scanner or a configuration that no longer finds secrets fails
# the check instead of passing it.
#
# Findings are printed redacted. Exit status: 0 clean, 1 findings or a failed
# self-test, 2 usage error or a copy without the full history.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo="$(cd "${1:-.}" && pwd)" || { echo "usage: $0 [REPO_DIR]" >&2; exit 2; }
config="${here}/.gitleaks.toml"

# A shallow clone has the latest commits only: a secret of an older one would
# pass unseen.
if [ "$(git -C "$repo" rev-parse --is-shallow-repository)" != false ]; then
  echo "check-secrets: this copy of the repository lacks a part of the history; run: git fetch --unshallow" >&2
  exit 2
fi

work="$(umask 077 && mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Build once, run many times: `go tool` verifies the module hashes in tools/go.sum.
go -C "${here}/tools" build -o "${work}/gitleaks" github.com/zricethezav/gitleaks/v8

scan() { # scan DIR REPORT
  "${work}/gitleaks" git --no-banner --redact --log-level warn \
    --config "$config" --report-format json --report-path "$2" "$1"
}

# 1. Self-test: a planted secret must be found.
planted="${work}/planted"
mkdir -p "$planted"
token="ghp_$(od -An -tx1 -N18 /dev/urandom | tr -d ' \n')"
printf 'package planted\n\nconst token = "%s"\n' "$token" > "${planted}/planted_test.go"
(
  cd "$planted"
  export GIT_CONFIG_NOSYSTEM=1 HOME="$planted" GIT_CEILING_DIRECTORIES="$work"
  git init -q
  git add planted_test.go
  git -c user.name=test -c user.email=test@example.org commit -q -m planted
)
set +e
scan "$planted" "${work}/planted.json" > /dev/null 2>&1
code=$?
set -e
if [ "$code" -ne 1 ] || ! grep -q '"RuleID": "github-pat"' "${work}/planted.json"; then
  echo "check-secrets: self-test failed: the planted token was not reported (exit ${code})" >&2
  exit 1
fi
echo "check-secrets: self-test passed (planted token reported)"

# 2. The repository: every commit reachable from HEAD.
if scan "$repo" "${work}/report.json"; then
  echo "check-secrets: no secrets found"
else
  echo "check-secrets: secrets found (values redacted); fix the commit or, for a fake test value, .gitleaks.toml" >&2
  exit 1
fi
