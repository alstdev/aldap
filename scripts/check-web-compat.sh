#!/usr/bin/env bash
# Browser compatibility check of the web interface (SPEC.md §20.6): the
# stylesheet, the script and the page templates use nothing that
# Chrome 109, Firefox 115 or Safari 16 lack, and nothing a strict
# Content-Security-Policy refuses.
#
#   scripts/check-web-compat.sh [DIR]      check DIR (default internal/web)
#   scripts/check-web-compat.sh --self-test  check that every rule fires
#
# Checked: *.css and *.js under */static/, *.html under */templates/.
#   - forbidden features: light-dark(), :has(), popover, :user-invalid,
#     CSS nesting, oklch(), color-mix(), @scope, anchor positioning,
#     View Transitions;
#   - backdrop-filter without the same -webkit- form in the same rule
#     (Safari before 18) or with a custom property in the value, which
#     Safari 18 ignores;
#   - one stylesheet and one script file, and beside them only the icons of
#     the tab: static/{portal,console}/icon*, the SVG with plain shapes only
#     (SPEC.md §41.4);
#   - no inline script, style or event handler in a template, no resource
#     of another site, no @import.
#
# Output: "file:line: rule: text". Exit status: 0 clean, 1 findings, 2 usage.
set -euo pipefail

# strip_comments FILE KIND prints the file without comments, keeping the
# line numbers. KIND is css, js or html.
strip_comments() {
  awk -v kind="$2" '
    {
      line = $0
      out = ""
      while (length(line) > 0) {
        if (inside) {
          i = index(line, close_mark)
          if (i == 0) { line = ""; break }
          line = substr(line, i + length(close_mark))
          inside = 0
          continue
        }
        open_mark = (kind == "html") ? "<!--" : "/*"
        close_mark = (kind == "html") ? "-->" : "*/"
        i = index(line, open_mark)
        if (i == 0) { out = out line; break }
        out = out substr(line, 1, i - 1)
        line = substr(line, i + length(open_mark))
        inside = 1
      }
      if (kind == "js") sub(/(^|[[:space:]])\/\/.*$/, "", out)
      print out
    }' "$1"
}

# report FILE KIND RULE REGEX prints every line of the file that matches.
report() {
  local file="$1" kind="$2" rule="$3" regex="$4"
  # grep ends with 1 when nothing matches: that is the clean case.
  { strip_comments "$file" "$kind" | grep -n -i -E -e "$regex" || true; } | while IFS= read -r hit; do
    printf '%s:%s: %s: %s\n' "$file" "${hit%%:*}" "$rule" "$(printf '%s' "${hit#*:}" | cut -c1-120)"
  done
}

# css_nesting FILE reports a style rule opened inside another style rule,
# and the nesting selector "&".
css_nesting() {
  strip_comments "$1" css | awk -v file="$1" '
    {
      n = length($0)
      for (i = 1; i <= n; i++) {
        c = substr($0, i, 1)
        if (quote != "") { if (c == quote) quote = ""; continue }
        if (c == "\"" || c == "\047") { quote = c; continue }
        if (c == "{") {
          p = prelude
          sub(/^[[:space:]]+/, "", p)
          kind = (substr(p, 1, 1) == "@") ? "at" : "rule"
          if (kind == "rule" && rules > 0) printf "%s:%d: CSS nesting: %s\n", file, NR, substr(p, 1, 100)
          if (kind == "rule") rules++
          stack[++depth] = kind
          prelude = ""
          continue
        }
        if (c == "}") {
          if (depth > 0) { if (stack[depth] == "rule") rules--; depth-- }
          prelude = ""
          continue
        }
        if (c == ";") { prelude = ""; continue }
        if (c == "&") printf "%s:%d: CSS nesting: the & selector\n", file, NR
        prelude = prelude c
      }
      prelude = prelude " "
    }'
}

# css_blur FILE reports a backdrop-filter that some of the browsers would
# not draw: without the same -webkit- form in its rule, or with a custom
# property in the value.
css_blur() {
  strip_comments "$1" css | awk -v file="$1" '
    function declaration(    name, value, i) {
      i = index(text, ":")
      name = tolower(substr(text, 1, i - 1))
      value = tolower(substr(text, i + 1))
      gsub(/[[:space:]]/, "", name)
      gsub(/[[:space:]]+/, " ", value)
      sub(/^ /, "", value)
      sub(/ $/, "", value)
      if (name == "backdrop-filter" || name == "-webkit-backdrop-filter") {
        if (value ~ /var *\(/) printf "%s:%d: backdrop-filter with a variable: %s\n", file, NR, substr(value, 1, 100)
        if (name == "backdrop-filter") { plain = value; line = NR } else { webkit = value }
      }
      text = ""
    }
    {
      n = length($0)
      for (i = 1; i <= n; i++) {
        c = substr($0, i, 1)
        if (quote != "") { if (c == quote) quote = ""; continue }
        if (c == "\"" || c == "\047") { quote = c; continue }
        if (c == "{") { text = plain = webkit = ""; continue }
        if (c == ";" || c == "}") declaration()
        else text = text c
        if (c == "}") {
          if (plain != "" && plain != webkit) printf "%s:%d: backdrop-filter without -webkit-: %s\n", file, line, substr(plain, 1, 100)
          plain = webkit = ""
        }
      }
      text = text " "
    }'
}

check_dir() {
  local dir="$1" file
  local -a css=() js=() html=()
  while IFS= read -r -d '' file; do
    case "$file" in
      */static/*.css) css+=("$file") ;;
      */static/*.js) js+=("$file") ;;
      */templates/*.html) html+=("$file") ;;
      */static/portal/icon.svg | */static/console/icon.svg)
        if grep -oE '</?[a-zA-Z][a-zA-Z0-9:-]*' "$file" | grep -qvE '^</?(svg|g|rect|path|circle)$' ||
          grep -qiE '[[:space:]](on[a-z]+|style|href|xlink:href)[[:space:]]*=|url\(|<[!?]' "$file"; then
          printf '%s:1: icon: only plain shapes are allowed in the SVG\n' "$file"
        fi ;;
      */static/portal/icon-*.png | */static/console/icon-*.png) ;;
      */static/*) printf '%s:1: static file: only one stylesheet, one script and the icons are served\n' "$file" ;;
    esac
  done < <(find "$dir" -type f \( -path '*/static/*' -o -path '*/templates/*.html' \) -print0 | sort -z)

  if [ "${#css[@]}" -ne 1 ]; then
    printf '%s:1: stylesheets: %d files, exactly one is allowed\n' "$dir" "${#css[@]}"
  fi
  if [ "${#js[@]}" -ne 1 ]; then
    printf '%s:1: scripts: %d files, exactly one is allowed\n' "$dir" "${#js[@]}"
  fi
  if [ "${#html[@]}" -eq 0 ]; then
    printf '%s:1: templates: none found\n' "$dir"
  fi

  for file in ${css[@]+"${css[@]}"}; do
    report "$file" css 'light-dark()' 'light-dark[[:space:]]*\('
    report "$file" css ':has()' ':has[[:space:]]*\('
    report "$file" css 'popover' 'popover'
    report "$file" css ':user-invalid' ':user-(in)?valid'
    report "$file" css 'oklch()' 'oklch[[:space:]]*\('
    report "$file" css 'color-mix()' 'color-mix[[:space:]]*\('
    report "$file" css '@scope' '@scope'
    report "$file" css 'anchor positioning' 'anchor-name|position-anchor|position-area|position-try|anchor(-size)?[[:space:]]*\(|anchor-scope'
    report "$file" css 'View Transitions' 'view-transition'
    report "$file" css '@import' '@import'
    report "$file" css 'resource of another site' 'url[[:space:]]*\([[:space:]]*["'\'']?[[:space:]]*(https?:)?//'
    css_nesting "$file"
    css_blur "$file"
  done
  for file in ${js[@]+"${js[@]}"}; do
    report "$file" js ':has()' ':has[[:space:]]*\('
    report "$file" js 'popover' 'popover'
    report "$file" js ':user-invalid' ':user-(in)?valid'
    report "$file" js 'View Transitions' 'viewtransition|view-transition'
    report "$file" js 'anchor positioning' 'anchor-name|position-anchor|position-area'
    report "$file" js 'inline style from a script' '\.style\.|\.cssText|setAttribute\([[:space:]]*["'\'']style'
    report "$file" js 'code from a string' '(^|[^[:alnum:]_.])eval[[:space:]]*\(|new[[:space:]]+Function|innerHTML|outerHTML|insertAdjacentHTML|document\.write'
    report "$file" js 'resource of another site' '["'\''](https?:)?//'
  done
  for file in ${html[@]+"${html[@]}"}; do
    report "$file" html 'popover' '[[:space:]]popover(target|targetaction)?([[:space:]=>]|$)'
    report "$file" html 'inline style' '<style([[:space:]>]|$)|[[:space:]]style[[:space:]]*='
    report "$file" html 'inline event handler' '<[^>]*[[:space:]]on[a-z]+[[:space:]]*='
    report "$file" html 'inline script' '<script[^>]*>[[:space:]]*[^<[:space:]]'
    report "$file" html 'inline script' '<script([[:space:]][^>]*)?>' | grep -v -E 'src=' || true
    report "$file" html 'javascript: address' '(href|src|action)[[:space:]]*=[[:space:]]*["'\'']?[[:space:]]*javascript:'
    report "$file" html 'resource of another site' '(src|href|action)[[:space:]]*=[[:space:]]*["'\'']?[[:space:]]*(https?:)?//'
  done
  return 0
}

run_check() {
  local findings
  findings="$(check_dir "$1")"
  if [ -n "$findings" ]; then
    printf '%s\n' "$findings"
    return 1
  fi
  return 0
}

# expect_rule DIR RULE fails unless the check of DIR reports RULE.
expect_rule() {
  local out
  out="$(check_dir "$1")"
  if ! grep -q -F -e ": $2" <<<"$out"; then
    printf 'self-test: the rule "%s" did not fire for %s\n%s\n' "$2" "$3" "$out" >&2
    return 1
  fi
}

self_test() {
  local tmp rc=0
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064 # the directory is known now
  trap "rm -rf '$tmp'" RETURN
  plant() { # plant NAME CSS JS HTML
    local d="$tmp/$1"
    mkdir -p "$d/ui/static" "$d/ui/templates"
    printf '%s\n' "$2" > "$d/ui/static/site.css"
    printf '%s\n' "$3" > "$d/ui/static/site.js"
    printf '%s\n' "$4" > "$d/ui/templates/page.html"
  }
  local ok_css='/* :has() and color-mix() are named in a comment only */
:root{--bg:#fff}
@media (prefers-color-scheme:dark){:root{--bg:#000}}
@container (min-width:40em){.a{display:grid;gap:8px}}
@supports (display:grid){@media (min-width:40em){.b>a:not([href]){color:var(--bg)}}}
.c::after{content:"{ & }"}
@supports ((-webkit-backdrop-filter:blur(1px)) or (backdrop-filter:blur(1px))){
.d{
  -webkit-backdrop-filter: blur(4px);
  backdrop-filter: blur(4px)
}
}'
  local ok_js='// a comment about popover
document.addEventListener("click", function (e) { var d = e.target.closest("details"); if (d) { d.open = false; } });'
  local ok_html='<!-- style="x" onclick= in a comment -->
<link rel="stylesheet" href="{{.CSS}}"><script src="{{.JS}}" defer></script>
<details class="menu"><summary>{{.T "menu.title"}}</summary></details><a href="/sign-in">x</a>'

  plant clean "$ok_css" "$ok_js" "$ok_html"
  if ! run_check "$tmp/clean" >&2; then
    echo 'self-test: a clean sample was reported' >&2
    rc=1
  fi

  local -a css_cases=(
    'light-dark()|.a{color:light-dark(#000,#fff)}'
    ':has()|.a:has(> b){color:red}'
    'popover|.a:popover-open{color:red}'
    ':user-invalid|input:user-invalid{color:red}'
    'oklch()|.a{color:oklch(60% 0.1 20)}'
    'color-mix()|.a{color:color-mix(in srgb, red, blue)}'
    '@scope|@scope (.a){b{color:red}}'
    'anchor positioning|.a{anchor-name:--x}'
    'anchor positioning|.a{top:anchor(bottom)}'
    'View Transitions|::view-transition-old(root){animation:none}'
    'View Transitions|@view-transition{navigation:auto}'
    'backdrop-filter without -webkit-|.a{backdrop-filter:blur(4px)}'
    'backdrop-filter without -webkit-|.a{backdrop-filter:blur(4px)}.b{-webkit-backdrop-filter:blur(4px)}'
    'backdrop-filter without -webkit-|.a{-webkit-backdrop-filter:blur(2px);color:red;backdrop-filter:blur(4px)}'
    'backdrop-filter with a variable|.a{-webkit-backdrop-filter:blur(var(--b));backdrop-filter:blur(var(--b))}'
    'backdrop-filter with a variable|.a{-webkit-backdrop-filter:var(--b);backdrop-filter:blur(4px)}'
    'CSS nesting|.a{color:red;.b{color:blue}}'
    'CSS nesting|.a{&:hover{color:blue}}'
    'CSS nesting|@media (min-width:1px){.a{b{color:blue}}}'
    '@import|@import "other.css";'
    'resource of another site|.a{background:url(https://cdn.example.org/a.png)}'
    'resource of another site|.a{background:url("//cdn.example.org/a.png")}'
  )
  local -a js_cases=(
    ':has()|document.querySelector("a:has(b)");'
    'popover|el.showPopover();'
    'View Transitions|document.startViewTransition(function () {});'
    'inline style from a script|el.style.display = "none";'
    'code from a string|el.innerHTML = text;'
    'code from a string|eval(text);'
    'resource of another site|fetch("https://api.example.org/");'
  )
  local -a html_cases=(
    'popover|<div popover id="m"></div>'
    'popover|<button popovertarget="m">x</button>'
    'inline style|<p style="color:red">x</p>'
    'inline style|<style>p{color:red}</style>'
    'inline event handler|<button onclick="go()">x</button>'
    'inline script|<script>go()</script>'
    'inline script|<script type="module">'
    'javascript: address|<a href="javascript:go()">x</a>'
    'resource of another site|<script src="https://cdn.example.org/a.js"></script>'
    'resource of another site|<link rel="stylesheet" href="//fonts.example.org/a.css">'
    'resource of another site|<form action="https://evil.example.org/">'
  )
  local c i=0
  for c in "${css_cases[@]}"; do
    i=$((i + 1))
    plant "css$i" "${c#*|}" "$ok_js" "$ok_html"
    expect_rule "$tmp/css$i" "${c%%|*}" "${c#*|}" || rc=1
  done
  for c in "${js_cases[@]}"; do
    i=$((i + 1))
    plant "js$i" "$ok_css" "${c#*|}" "$ok_html"
    expect_rule "$tmp/js$i" "${c%%|*}" "${c#*|}" || rc=1
  done
  for c in "${html_cases[@]}"; do
    i=$((i + 1))
    plant "html$i" "$ok_css" "$ok_js" "${c#*|}"
    expect_rule "$tmp/html$i" "${c%%|*}" "${c#*|}" || rc=1
  done

  plant two "$ok_css" "$ok_js" "$ok_html"
  cp "$tmp/two/ui/static/site.css" "$tmp/two/ui/static/second.css"
  expect_rule "$tmp/two" 'stylesheets: 2 files' 'two stylesheets' || rc=1
  plant font "$ok_css" "$ok_js" "$ok_html"
  : > "$tmp/font/ui/static/font.woff2"
  expect_rule "$tmp/font" 'static file' 'a third static file' || rc=1

  local ok_svg='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><g><rect width="64" height="64" fill="#2457d6"/></g></svg>'
  plant icons "$ok_css" "$ok_js" "$ok_html"
  mkdir -p "$tmp/icons/ui/static/portal" "$tmp/icons/ui/static/console"
  printf '%s\n' "$ok_svg" > "$tmp/icons/ui/static/portal/icon.svg"
  : > "$tmp/icons/ui/static/console/icon-32.png"
  if ! run_check "$tmp/icons" >&2; then
    echo 'self-test: the icons of the tab were reported' >&2
    rc=1
  fi
  local name
  for name in portal/photo.png portal/icon.gif other/icon.svg icon-32.png; do
    i=$((i + 1))
    plant "image$i" "$ok_css" "$ok_js" "$ok_html"
    mkdir -p "$(dirname "$tmp/image$i/ui/static/$name")"
    printf '%s\n' "$ok_svg" > "$tmp/image$i/ui/static/$name"
    expect_rule "$tmp/image$i" 'static file' "$name" || rc=1
  done
  local -a svg_cases=(
    '<script>go()</script>'
    '<rect onload="go()"/>'
    '<image href="/a.png"/>'
    '<rect style="fill:red"/>'
    '<rect fill="url(#a)"/>'
    '<foreignObject></foreignObject>'
  )
  for c in "${svg_cases[@]}"; do
    i=$((i + 1))
    plant "svg$i" "$ok_css" "$ok_js" "$ok_html"
    mkdir -p "$tmp/svg$i/ui/static/portal"
    printf '<svg xmlns="http://www.w3.org/2000/svg">%s</svg>\n' "$c" > "$tmp/svg$i/ui/static/portal/icon.svg"
    expect_rule "$tmp/svg$i" 'icon' "$c" || rc=1
  done

  [ "$rc" -eq 0 ] && echo "web-compat self-test: $i planted samples reported, the clean sample passed"
  return "$rc"
}

case "${1:-}" in
  --self-test)
    self_test
    ;;
  -h | --help)
    sed -n '2,23p' "$0"
    ;;
  -*)
    echo "usage: $0 [DIR | --self-test]" >&2
    exit 2
    ;;
  *)
    dir="${1:-internal/web}"
    if [ ! -d "$dir" ]; then
      echo "$0: no directory $dir" >&2
      exit 2
    fi
    run_check "$dir"
    echo "web-compat: $dir is clean"
    ;;
esac
