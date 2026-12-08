#!/usr/bin/env bash
# Documentation checks of the Markdown files tracked by git:
#   - every relative link [text](path) or [ref]: path points to an existing
#     file or directory (anchors and query strings are ignored; absolute URLs,
#     mailto: and in-page #anchors are not checked).
#
#   scripts/check-docs.sh [REPO_DIR]
#
# Output: "file:line: broken link <target>". Exit status: 0 clean, 1 findings.
set -euo pipefail

cd "${1:-.}"
fail=0
while IFS= read -r -d '' md; do
  dir="$(dirname "$md")"
  # Fenced code blocks are skipped; each link target is printed as "line<TAB>target".
  while IFS=$'\t' read -r line target; do
    path="${target%%#*}"
    path="${path%%\?*}"
    [ -n "$path" ] || continue
    case "$path" in
      /*) resolved=".${path}" ;;
      *) resolved="${dir}/${path}" ;;
    esac
    if [ ! -e "$resolved" ]; then
      printf '%s:%s: broken link %s\n' "$md" "$line" "$target"
      fail=1
    fi
  done < <(awk '
    /^[[:space:]]*(```|~~~)/ { fence = !fence; next }
    fence { next }
    {
      s = $0
      gsub(/`[^`]*`/, "", s)
      while (match(s, /\]\([^)[:space:]]+\)/)) {
        t = substr(s, RSTART + 2, RLENGTH - 3)
        print NR "\t" t
        s = substr(s, RSTART + RLENGTH)
      }
      if (match($0, /^[[:space:]]*\[[^]]+\]:[[:space:]]+[^[:space:]]+/)) {
        t = $0; sub(/^[[:space:]]*\[[^]]+\]:[[:space:]]+/, "", t); sub(/[[:space:]].*$/, "", t)
        print NR "\t" t
      }
    }' "$md" | grep -Ev $'\t''([a-zA-Z][a-zA-Z0-9+.-]*:|#|<)' || true)
done < <(git ls-files -z -- '*.md')
exit "$fail"
