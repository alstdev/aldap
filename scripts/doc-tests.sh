#!/usr/bin/env bash
# Runs the tests that compare documents with the code (SPEC §45.4): the tests
# scripts/changes.sh names in doc_tests= for the changed documents.
#
#   scripts/doc-tests.sh PACKAGE=TESTS...
#
# TESTS is a regular expression for the whole name of a test. A package
# without such a test is an error: an empty run proves nothing.
set -euo pipefail

[ "$#" -gt 0 ] || { echo "usage: scripts/doc-tests.sh PACKAGE=TESTS..." >&2; exit 2; }
fail=0
for item in "$@"; do
  pkg="${item%%=*}"
  run="^(${item#*=})\$"
  if [ -z "$(go test -list "$run" "$pkg" | grep '^Test' || true)" ]; then
    echo "$pkg has no test $run" >&2
    fail=1
    continue
  fi
  go test -count=1 -run "$run" "$pkg" || fail=1
done
exit "$fail"
