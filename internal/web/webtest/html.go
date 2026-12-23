package webtest

import (
	"html"
	"regexp"
	"strings"
)

var (
	reComment = regexp.MustCompile(`(?s)<!--.*?-->`)
	reHidden  = regexp.MustCompile(`(?is)<(script|style|svg)\b[^>]*>.*?</(script|style|svg)>`)
	reNamed   = regexp.MustCompile(`(?is)<svg\b[^>]*\saria-label="([^"]*)"[^>]*>.*?</svg>`)
	reTag     = regexp.MustCompile(`(?s)<(/?)([a-zA-Z][a-zA-Z0-9]*)\b((?:"[^"]*"|'[^']*'|[^>"'])*)>`)
	reAttr    = regexp.MustCompile(`(?s)\b(aria-label|title|placeholder|alt)="([^"]*)"`)
	reSpace   = regexp.MustCompile(`[\s\x{00a0}\x{202f}]+`)

	reScript    = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	reStyleTag  = regexp.MustCompile(`(?i)<style\b`)
	reStyleAttr = regexp.MustCompile(`(?i)\sstyle\s*=`)
	reHandler   = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	reJSURL     = regexp.MustCompile(`(?i)(href|src|action)\s*=\s*["']?\s*javascript:`)
	reExternal  = regexp.MustCompile(`(?i)\b(src|href|action)\s*=\s*["']?\s*(https?:)?//`)
	reSrcAttr   = regexp.MustCompile(`(?i)\bsrc\s*=`)
	// reOutLink is a link that leaves for another site: an anchor with an
	// https address only, that gives the new page neither a handle to
	// this one nor its address (SPEC §22.1). It loads nothing.
	reOutLink    = regexp.MustCompile(`(?is)^<a\s+href="https://[^"\s]+"\s+rel="noopener noreferrer">$`)
	inlineTags   = map[string]bool{"b": true, "strong": true, "code": true, "span": true, "em": true, "small": true, "i": true, "u": true, "abbr": true, "time": true, "kbd": true, "bdi": true}
	norm         = strings.NewReplacer(" ", " ", " ", " ")
	_            = norm
	blockBreaker = "\x00"
)

// Normalize collapses white space, no-break spaces included.
func Normalize(s string) string {
	return strings.TrimSpace(reSpace.ReplaceAllString(s, " "))
}

// VisibleText returns what a person reads on a page, in order: the text
// of every block (inline elements are joined with their neighbors; a
// link is a block, like a button) and,
// marked with "@", the texts of aria-label, title, placeholder and alt.
// Scripts, styles and drawings are skipped; a drawing with a name of its
// own, as the lettering has, is read by that name.
func VisibleText(page string) []string {
	page = reComment.ReplaceAllString(page, "")
	page = reNamed.ReplaceAllString(page, blockBreaker+"@$1"+blockBreaker)
	page = reHidden.ReplaceAllString(page, "")
	page = reTag.ReplaceAllStringFunc(page, func(tag string) string {
		m := reTag.FindStringSubmatch(tag)
		var attrs strings.Builder
		for _, a := range reAttr.FindAllStringSubmatch(m[3], -1) {
			if Normalize(a[2]) != "" {
				attrs.WriteString(blockBreaker + "@" + a[2] + blockBreaker)
			}
		}
		if inlineTags[strings.ToLower(m[2])] {
			return attrs.String()
		}
		return blockBreaker + attrs.String()
	})
	var out []string
	for _, part := range strings.Split(page, blockBreaker) {
		if t := Normalize(html.UnescapeString(part)); t != "" && !strings.HasPrefix(strings.ToLower(t), "<!doctype") {
			out = append(out, t)
		}
	}
	return out
}

// Reporter is the part of testing.TB the checks need.
type Reporter interface {
	Helper()
	Errorf(format string, args ...any)
}

// CheckNoInline fails the test when a page carries an inline script, an
// inline style, an event-handler attribute or a resource of another site
// (SPEC §20.3, §20.6): everything the Content-Security-Policy forbids.
func CheckNoInline(t Reporter, name, page string) {
	t.Helper()
	for _, m := range reScript.FindAllStringSubmatch(page, -1) {
		if !reSrcAttr.MatchString(m[1]) || strings.TrimSpace(m[2]) != "" {
			t.Errorf("%s: inline script: %.80q", name, m[0])
		}
	}
	if loc := reStyleTag.FindStringIndex(page); loc != nil {
		t.Errorf("%s: style element", name)
	}
	// Attributes are looked for inside tags only: a text that a page
	// shows escaped is not markup.
	for _, tag := range reTag.FindAllString(page, -1) {
		for what, re := range map[string]*regexp.Regexp{
			"style attribute": reStyleAttr, "event handler attribute": reHandler,
			"javascript: address": reJSURL, "resource of another site": reExternal,
		} {
			if re == reExternal && reOutLink.MatchString(tag) {
				continue
			}
			if re.MatchString(tag) {
				t.Errorf("%s: %s: %.120q", name, what, tag)
			}
		}
	}
}
