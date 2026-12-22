package admin

import (
	"net/url"
	"strings"

	"aldap/internal/web/core"
)

// hintPrefix is the prefix of the hints of the keys of the configuration
// in the catalogs: keyhint.<pattern>, the pattern as the documentation of
// the configuration names the key (SPEC §33.10).
const hintPrefix = "keyhint."

// keyRow is one key of the configuration on a page of the console: its
// value in force, where it comes from and what it means (SPEC §33.10).
type keyRow struct {
	Key, Hint string
	// Value is the value as JSON text; empty when Note stands for it.
	Value string
	// Note stands for a value the page does not show as text: a secret
	// set or not, an empty value, a key of level 3 without the permission
	// of the server.
	Note   string
	Origin string
	// EditHref leads to the page that changes the key; empty when the
	// console cannot. Console marks a value given in the console, which
	// can return to the value of the file.
	EditHref string
	Console  bool
	// Guide leads to the explanation of the key, GuideText names the link
	// («How it works»); empty without one.
	Guide, GuideText string
}

// Names of the key whose ways are explained on the page of its application
// (SPEC §33.10, §36.5).
const (
	approveModePattern = "profile.<name>.approve_mode"
	keyGuide           = "guide"
)

// guideHref is the address of the explanation of a key; empty for a key
// without one.
func guideHref(key string) string {
	rest, ok := strings.CutPrefix(key, "profile.")
	name, mode := strings.CutSuffix(rest, ".approve_mode")
	if !ok || !mode || !profileOK(name) {
		return ""
	}
	return pathApp + "?" + url.Values{"name": {name}, keyGuide: {core.GuideApproveMode}}.Encode() + "#guide"
}

// keyHint is the hint of a key by its pattern; empty without one.
func (p *panelPage) keyHint(pattern string) string {
	if pattern == "" || !p.Catalog().Has(hintPrefix+pattern) {
		return ""
	}
	return p.T(hintPrefix + pattern)
}

// keyRowOf is a key of the configuration as the page shows it. hidden: a
// key of level 3 without the permission of the server, shown by its name
// and hint only.
func (p *panelPage) keyRowOf(key, pattern, value, origin string, secret, empty, hidden bool) keyRow {
	r := keyRow{Key: key, Hint: p.keyHint(pattern), Guide: guideHref(key), GuideText: p.T("apps.guide.link")}
	switch {
	case hidden:
		r.Note = p.T("keys.permit")
		return r
	case secret && empty:
		r.Note = p.T("keys.unset")
	case secret:
		r.Note = p.T("apps.settings.set")
	case empty:
		r.Note = p.T("keys.unset")
	default:
		r.Value = value
	}
	r.Origin = p.T("apps.origin.default")
	if k, ok := originKeys[origin]; ok {
		r.Origin = p.T(k)
	}
	return r
}

// appKeyRows are the keys of an application on its page.
func (p *panelPage) appKeyRows(in []core.AppSetting) []keyRow {
	out := make([]keyRow, 0, len(in))
	for _, s := range in {
		out = append(out, p.keyRowOf(s.Key, s.Pattern, s.Value, s.Origin, s.Secret, s.Empty, s.Hidden))
	}
	return out
}
