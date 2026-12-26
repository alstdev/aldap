#!/usr/bin/env bash
# Fails when the working tree or the commit metadata of the current branch
# carries personal or session data (docs/DECISIONS.md «Privacy check»).
#
#   FORBIDDEN_TOKENS="a,b" scripts/check-privacy.sh [DIR]
#
# FORBIDDEN_TOKENS  strings that must not appear anywhere (comma or newline
#                   separated, case-insensitive). Never stored in the repository:
#                   CI reads them from the FORBIDDEN_TOKENS secret.
# ALLOWED_COMMIT_EMAILS  author/committer addresses accepted in commits (comma
#                   separated); default: the project commit identity and the
#                   GitHub service address.
#
# Built-in checks (case-insensitive, every file except the .git directory or the
# .git file of a worktree, binary files skipped):
# commit trailers that attribute or link a session, session links, session
# branch names, e-mail addresses outside reserved domains, home directories
# other than generic examples.
#
# Output: "path:line: check" or "commit <hash>: check". The matched text is never
# printed. Exit status: 0 clean, 1 findings, 2 usage error or a copy without the
# full history (the commits it lacks would pass unseen).
set -euo pipefail

root="${1:-.}"
[ -d "$root" ] || { echo "usage: $0 [DIR]" >&2; exit 2; }
cd "$root"

if git rev-parse --verify -q HEAD >/dev/null 2>&1 && [ "$(git rev-parse --is-shallow-repository)" != false ]; then
  echo "check-privacy: this copy of the repository lacks a part of the history; run: git fetch --unshallow" >&2
  exit 2
fi

allowed_emails="${ALLOWED_COMMIT_EMAILS:-noreply@anthropic.com,noreply@github.com}"

work="$(umask 077 && mktemp -d)"
trap 'rm -rf "$work"' EXIT
findings="$work/findings"
: > "$findings"

# grep_tree PATTERN_ARGS... — prints path:line of matching lines only.
grep_tree() {
  grep -rnIi --exclude-dir=.git --exclude=.git "$@" . 2>/dev/null | cut -d: -f1,2 | sed 's#^\./##' || true
}

report() { # report CHECK < path:line lines
  while IFS= read -r loc; do
    [ -n "$loc" ] && printf '%s: %s\n' "$loc" "$1" >> "$findings"
  done
}

# 1. Forbidden tokens (fixed strings).
tokens="$work/tokens"
printf '%s\n' "${FORBIDDEN_TOKENS:-}" | tr ',' '\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep -v '^$' > "$tokens" || true
if [ -s "$tokens" ]; then
  grep_tree -F -f "$tokens" | report "forbidden token"
else
  echo "check-privacy: FORBIDDEN_TOKENS is empty, only the built-in checks run" >&2
fi

# The patterns below are written so that this file does not match itself.
trailer_re='(^|[^[:alnum:]])(co-authored-by|claude-session)[[:space:]]*:'
session_re='claude\.(ai|com)/(code|chat)/|generated with \[?claude'
branch_re='(^|[^.[:alnum:]_/-])(claude|aiworker)/[a-z0-9]+(-[a-z0-9]+)+'

# 2. Session attribution and links.
grep_tree -E "$trailer_re" | report "commit trailer"
grep_tree -E "$session_re" | report "session link or marker"

# 3. Session branch names.
grep_tree -E "$branch_re" | report "session branch name"

# 4. E-mail addresses outside reserved domains (RFC 2606/6761: .example,
#    .test, .invalid, .local, example.com/net/org; the test domain test.aldap)
#    and other than the allowed commit identities. Go module versions
#    (x@v1.2.3) and systemd instance units (user@1001.service) are not addresses.
#    Exception: the licence texts of internal/licenses/texts/*.txt keep the
#    copyright lines of third-party authors verbatim, as their licences require;
#    the tests of internal/licenses hold each file byte for byte equal to the
#    licence of a module linked into a binary (docs/DECISIONS.md «Licence texts
#    and the privacy check»). Only this check skips them.
allowed="$work/allowed"
printf '%s\n' "$allowed_emails" | tr ',' '\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]' | grep -v '^$' > "$allowed" || true
{ grep -rnIoiE --exclude-dir=.git --exclude=.git '[[:alnum:]._%+-]+@[[:alnum:].-]+\.[[:alpha:]]{2,}' . 2>/dev/null || true; } |
  awk -F: -v allowed_file="$allowed" '
  BEGIN { while ((getline a < allowed_file) > 0) ok[a] = 1 }
  {
    addr = tolower($3); sub(/^[^[:alnum:]]+/, "", addr); dom = addr; sub(/^[^@]*@/, "", dom)
    if (addr in ok) next
    if (dom ~ /^v[0-9]/) next
    if (dom ~ /\.(service|socket|target|timer|mount|slice)$/) next
    if (dom ~ /(^|\.)(example|test|invalid|local)$/) next
    if (dom ~ /(^|\.)example\.(com|net|org)$/) next
    if (dom == "test.aldap" || dom ~ /\.test\.aldap$/) next
    sub(/^\.\//, "", $1)
    if ($1 ~ /^internal\/licenses\/texts\/[^\/]+\.txt$/) next
    print $1 ":" $2
  }' | sort -u | report "e-mail address outside reserved domains"

# 5. Home directories other than generic examples (case-sensitive: /users/ in
#    URL paths is not a home directory).
{ grep -rnIoE --exclude-dir=.git --exclude=.git '(/home/|/Users/|[A-Za-z]:\\Users\\)[[:alnum:]._-]+' . 2>/dev/null || true; } |
  awk -F: '{
    n = $0; sub(/^[^:]*:[^:]*:/, "", n); sub(/^.*(\/home\/|\/Users\/|\\Users\\)/, "", n); n = tolower(n)
    if (n ~ /^(aldap|jsmith|example|alice)$/) next
    sub(/^\.\//, "", $1); print $1 ":" $2
  }' | sort -u | report "home directory path"

# 6. Commit metadata of the current branch: addresses, trailers, tokens.
if git rev-parse --verify -q HEAD >/dev/null 2>&1; then
  while IFS=$'\t' read -r hash ae ce; do
    for e in "$ae" "$ce"; do
      if ! grep -qxF -- "$(printf '%s' "$e" | tr '[:upper:]' '[:lower:]')" "$allowed"; then
        printf 'commit %s: author or committer address\n' "$hash" >> "$findings"
        break
      fi
    done
  done < <(git log --format='%H%x09%ae%x09%ce' HEAD)
  while IFS= read -r hash; do
    msg="$work/msg"
    git log -1 --format='%an%n%cn%n%B' "$hash" > "$msg"
    if grep -qiE "$trailer_re|$session_re" "$msg"; then
      printf 'commit %s: trailer or session link in message\n' "$hash" >> "$findings"
    fi
    if [ -s "$tokens" ] && grep -qiF -f "$tokens" "$msg"; then
      printf 'commit %s: forbidden token in metadata\n' "$hash" >> "$findings"
    fi
  done < <(git rev-list HEAD)
fi

if [ -s "$findings" ]; then
  sort -u "$findings"
  echo "check-privacy: $(sort -u "$findings" | wc -l | tr -d ' ') finding(s)" >&2
  exit 1
fi
echo "check-privacy: clean" >&2
