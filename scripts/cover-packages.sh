#!/usr/bin/env bash
# Per-package coverage gate (TESTING.md «Пороги покриття»): reads a Go
# coverage profile and fails when a listed package is below its minimum.
#
#   scripts/cover-packages.sh PROFILE PKG=MIN...
#
# PKG is the import path below the module (internal/store); MIN is a
# percentage. A listed package without statements in the profile fails too:
# a renamed package must not silently leave the gate.
#
# Exit status: 0 every package meets its minimum, 1 otherwise, 2 usage error.
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $0 PROFILE PKG=MIN..." >&2
  exit 2
fi
profile="$1"
shift
[[ -r "$profile" ]] || { echo "$0: cannot read $profile" >&2; exit 2; }

awk -v specs="$*" '
  BEGIN {
    n = split(specs, list, " ")
    for (i = 1; i <= n; i++) {
      split(list[i], kv, "=")
      want[kv[1]] = kv[2] + 0
    }
  }
  NR == 1 { next } # mode: line
  {
    # module/pkg/file.go:a.b,c.d statements count
    split($1, loc, ":")
    file = loc[1]
    pkg = file
    sub(/\/[^\/]*$/, "", pkg)
    sub(/^[^\/]*\//, "", pkg)
    if (!(pkg in want)) next
    # The same block appears once per test binary that covers it.
    block = $1
    if (!(block in seen)) { seen[block] = 1; total[pkg] += $2 }
    if ($3 > 0 && !(block in hit)) { hit[block] = 1; covered[pkg] += $2 }
  }
  END {
    bad = 0
    for (p in want) {
      if (total[p] == 0) { printf "coverage %s: no statements in the profile\n", p; bad = 1; continue }
      pct = 100 * covered[p] / total[p]
      if (pct < want[p]) { printf "coverage %s %.1f%% < %d%%\n", p, pct, want[p]; bad = 1 }
      else printf "coverage %s %.1f%%\n", p, pct
    }
    exit bad
  }
' "$profile"
