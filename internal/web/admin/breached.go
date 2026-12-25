package admin

// This file: the lists of breached passwords by link on the Settings page
// (SPEC §31.8): the fields of the group policy, the state of each list and
// «Download now». A link may carry a token: the core shows a saved link as
// https://<host>/…, and the page never repeats a link in a message.

import (
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// pathBreachedUpdate is the form of «Download now».
const pathBreachedUpdate = "/settings/breached/update"

// Names of the fields of the lists by link.
const (
	fieldBreachedURLs    = "breached_urls"
	fieldBreachedRefresh = "breached_refresh"
	fieldBreachedMax     = "breached_max_entries"
	// fieldOnSignIn is what a sign-in with a breached password does.
	fieldOnSignIn = "breached_on_sign_in"
	// fieldLinks is the kind of the field of links: one per line.
	fieldLinks = "links"
)

// breachedMaxEntries bounds the field of the entries taken of each list;
// the core takes any whole number from 0.
const breachedMaxEntries = math.MaxInt32

// shortSuffix ends a link the core shows shortened (https://<host>/…).
const shortSuffix = "…"

// breachedOn reports settings that describe the lists by link and do not
// turn the comparison off.
func breachedOn(pol *core.PolicySettings) bool {
	return pol != nil && pol.Breached.MaxURLs > 0 && !pol.Breached.Off
}

// onSignInOn reports settings that say what a sign-in with a breached
// password does and do not turn the comparison off.
func onSignInOn(pol *core.PolicySettings) bool {
	return pol != nil && pol.Breached.OnSignIn != "" && !pol.Breached.Off
}

// linkLines are the lines of the field of links without spaces around
// them; empty lines are dropped.
func linkLines(raw string) []string {
	var out []string
	for line := range strings.Lines(raw) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// Problems of the field of links.
const (
	linksNone   = "none"
	linksCount  = "count"
	linksShort  = "short"
	linksBad    = "link"
	linksRepeat = "repeat"
)

// linkProblem is the first problem of the field of links; Line and Other
// count from 1.
type linkProblem struct {
	Kind        string
	Line, Other int
}

// checkLinks checks the lines of the field before the core is asked: the
// rules of config.CheckBreachedURL that need no name lookup, the number
// of links, and the shortened lines, which keep only the link in force on
// the same line. The links of the file, all of them as the page shows
// them, go back to the file. The core checks every link again.
func checkLinks(lines []string, b core.BreachedSettings) (linkProblem, bool) {
	switch {
	case slices.Equal(lines, b.ConfiguredURLs) && len(lines) <= b.MaxURLs && (len(lines) > 0 || b.File):
		return linkProblem{}, true
	case len(lines) > b.MaxURLs:
		return linkProblem{Kind: linksCount}, false
	case len(lines) == 0 && !b.File:
		return linkProblem{Kind: linksNone}, false
	}
	seen := map[string]int{}
	for i, line := range lines {
		if i < len(b.URLs) && line == b.URLs[i] {
			continue
		}
		if strings.HasSuffix(line, shortSuffix) {
			return linkProblem{Kind: linksShort, Line: i + 1}, false
		}
		if !breachedLink(line) {
			return linkProblem{Kind: linksBad, Line: i + 1}, false
		}
		if j, ok := seen[line]; ok {
			return linkProblem{Kind: linksRepeat, Line: i + 1, Other: j + 1}, false
		}
		seen[line] = i
	}
	return linkProblem{}, true
}

// breachedLink reports a link the core may take: https with a host and
// no part after # (the rule of config.CheckBreachedURL without the
// addresses of the internal network, which only the core tells; a test
// compares the two).
func breachedLink(raw string) bool {
	if len(raw) > core.BreachedLinkMaxLen || strings.Contains(raw, "#") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.Fragment == ""
}

// breachedFields are the fields of the lists by link in the group policy.
func (f settingFields) breached(b core.BreachedSettings, form settingsForm) []settingView {
	p := f.p
	links := f.item("settings.breached_urls.", fieldBreachedURLs, p.T("settings.breached_urls.empty"))
	if len(b.URLs) > 0 {
		links.Value = strings.Join(b.URLs, "\n")
	}
	links.Kind, links.Input, links.Max, links.Lines = fieldLinks, form.breachedLinks, b.MaxURLs*(core.BreachedLinkMaxLen+1), len(b.URLs) > 0
	if f.refused[fieldBreachedURLs] {
		links.Error = p.T("settings.breached_urls.error_refused")
		if pr, ok := checkLinks(linkLines(form.breachedLinks), b); !ok {
			links.Error = linkError(p.Catalog(), pr, b)
		}
	}
	refresh := f.number("settings.breached_refresh.", fieldBreachedRefresh, p.Catalog().Span(time.Duration(b.RefreshS)*time.Second), form.breachedHours,
		int(b.MinRefreshS/3600), int(b.MaxRefreshS/3600), p.T("settings.unit.hours"))
	most := f.number("settings.breached_max.", fieldBreachedMax, p.T("settings.breached_max.all"), form.breachedMax, 0, breachedMaxEntries, "")
	// The bound is no advice: the hint says what 0 means instead.
	most.Hint = p.T("settings.breached_max.hint")
	if b.MaxEntries > 0 {
		most.Value = p.N("settings.breached_max.count", b.MaxEntries)
	}
	if f.refused[fieldBreachedMax] {
		most.Error = p.T("settings.breached_max.error")
	}
	return []settingView{links, refresh, most}
}

// onSignIn is the field of what a sign-in with a breached password does:
// a warning or nothing. While the configuration file asks for a change
// of the password, the page shows the value without a field.
func (f settingFields) onSignIn(b core.BreachedSettings, form settingsForm) settingView {
	p := f.p
	labels := map[string]string{
		core.OnSignInWarn: p.T("settings.breached_on_sign_in.warn"), core.OnSignInOff: p.T("settings.breached_on_sign_in.off"),
		core.OnSignInMustChange: p.T("settings.breached_on_sign_in.must_change"),
	}
	v := f.item("settings.breached_on_sign_in.", fieldOnSignIn, orDash(labels[b.OnSignIn]))
	if b.ConfiguredOnSignIn == core.OnSignInMustChange {
		v.Kind, v.Hint = fieldFixed, p.T("settings.breached_on_sign_in.fixed")
		return v
	}
	v.Kind = fieldChoice
	v.Options = []optionView{
		{Value: core.OnSignInWarn, Label: labels[core.OnSignInWarn], Checked: form.onSignIn != core.OnSignInOff},
		{Value: core.OnSignInOff, Label: labels[core.OnSignInOff], Checked: form.onSignIn == core.OnSignInOff},
	}
	if f.refused[fieldOnSignIn] {
		v.Error = p.T("settings.breached_on_sign_in.error")
	}
	return v
}

// linkError says what is wrong with the field of links, without the
// link itself.
func linkError(cat *ui.Catalog, pr linkProblem, b core.BreachedSettings) string {
	switch pr.Kind {
	case linksNone:
		return cat.T("settings.breached_urls.error_none")
	case linksCount:
		return cat.N("settings.breached_urls.error_count", b.MaxURLs)
	case linksShort:
		return cat.T("settings.breached_urls.error_short", "line", pr.Line)
	case linksRepeat:
		return cat.T("settings.breached_urls.error_repeat", "line", pr.Line, "other", pr.Other)
	}
	return cat.T("settings.breached_urls.error_link", "line", pr.Line)
}

// breachedWith is the state of the lists the values saved in the console
// would make.
func breachedWith(b core.BreachedSettings, o core.PolicyOverride) core.BreachedSettings {
	b.URLs, b.RefreshS, b.MaxEntries = b.ConfiguredURLs, b.ConfiguredRefreshS, b.ConfiguredMaxEntries
	if o.BreachedURLs != nil {
		b.URLs = *o.BreachedURLs
	}
	if o.BreachedRefresh != nil {
		b.RefreshS = *o.BreachedRefresh
	}
	if o.BreachedMaxEntries != nil {
		b.MaxEntries = *o.BreachedMaxEntries
	}
	if b.OnSignIn != "" {
		b.OnSignIn = b.ConfiguredOnSignIn
		if o.BreachedOnSignIn != nil && b.ConfiguredOnSignIn != core.OnSignInMustChange {
			b.OnSignIn = *o.BreachedOnSignIn
		}
	}
	return b
}

// onSignInOf turns the choice for a sign-in with a breached password into
// the value the storage keeps: a warning or nothing. While the
// configuration file asks for a change of the password, the stored value
// stays.
func (f settingsForm) onSignInOf(pol *core.PolicySettings, out *core.PolicyOverride, bad map[string]bool) {
	b := pol.Breached
	if b.ConfiguredOnSignIn == core.OnSignInMustChange {
		return
	}
	if f.onSignIn != core.OnSignInWarn && f.onSignIn != core.OnSignInOff {
		bad[fieldOnSignIn] = true
		return
	}
	out.BreachedOnSignIn = pick(f.onSignIn, b.OnSignIn, b.ConfiguredOnSignIn, pol.Stored.BreachedOnSignIn)
}

// breached turns the fields of the lists by link into the values the
// storage keeps. Lines left as the page showed them keep the saved
// links: the core puts them back.
func (f settingsForm) breached(pol *core.PolicySettings, out *core.PolicyOverride, num func(name, value string, minValue, maxValue int) int, bad map[string]bool) {
	b, st := pol.Breached, pol.Stored
	lines := linkLines(f.breachedLinks)
	if _, ok := checkLinks(lines, b); !ok || len(f.breachedLinks) > b.MaxURLs*(core.BreachedLinkMaxLen+2) {
		bad[fieldBreachedURLs] = true
	}
	switch {
	case slices.Equal(lines, b.URLs):
		out.BreachedURLs = st.BreachedURLs
	case slices.Equal(lines, b.ConfiguredURLs):
		out.BreachedURLs = nil
	default:
		if lines == nil {
			lines = []string{}
		}
		out.BreachedURLs = &lines
	}
	hours := int64(num(fieldBreachedRefresh, f.breachedHours, int(b.MinRefreshS/3600), int(b.MaxRefreshS/3600)))
	switch {
	case hours == b.RefreshS/3600:
		out.BreachedRefresh = st.BreachedRefresh
	case hours*3600 != b.ConfiguredRefreshS:
		s := hours * 3600
		out.BreachedRefresh = &s
	default:
		out.BreachedRefresh = nil
	}
	most := num(fieldBreachedMax, f.breachedMax, 0, breachedMaxEntries)
	out.BreachedMaxEntries = pick(most, b.MaxEntries, b.ConfiguredMaxEntries, st.BreachedMaxEntries)
}

// breachedView is the state of the lists of breached passwords under the
// settings.
type breachedView struct {
	Rows []breachedRow
	// Total and File describe the lists in force; Stale and Updating
	// are notes, empty when they do not apply.
	Total    string
	File     string
	Stale    string
	Updating string
	// Download offers «Download now»: the role admin, a console that may
	// change things and at least one link.
	Download bool
}

// breachedRow is one list by link: never the link, its position and its
// site only.
type breachedRow struct {
	Index   string
	Host    string
	Last    string
	ISO     string
	Entries string
	Size    string
	State   ui.Chip
	// Error says why the last download failed.
	Error string
}

// breachedState reads the state of the lists for the settings page; nil
// when the page has no lists by link or the core cannot tell.
func (h *Handler) breachedState(r *http.Request, p *settingsPage, s core.Settings) *breachedView {
	if !p.Vault() || !breachedOn(s.Policy) {
		return nil
	}
	st, err := h.core.AdminBreached(r.Context(), p.who)
	if err != nil {
		h.log.Warn("state of the lists of breached passwords not read", "err", err)
		return nil
	}
	cat := p.Catalog()
	v := &breachedView{Total: cat.T("settings.lists.total", "n", cat.Num(st.Entries))}
	if st.File != nil {
		v.File = cat.N("settings.lists.file", st.File.Entries, "size", sizeText(cat, st.File.Size))
	}
	if st.Stale {
		v.Stale = cat.T("settings.lists.stale")
	}
	if st.Updating {
		v.Updating = cat.T("settings.lists.updating")
	}
	readOnly := p.sess.Console != nil && p.sess.Console.ReadOnly
	v.Download = p.Admin() && !readOnly && len(st.Sources) > 0
	for _, src := range st.Sources {
		row := breachedRow{Index: p.Num(src.Index), Host: src.Host, Last: cat.T("settings.lists.never"), Entries: "—", Size: "—"}
		if src.LastSuccess != nil {
			row.Last, row.ISO = cat.DayTime(*src.LastSuccess, p.Now), src.LastSuccess.UTC().Format(time.RFC3339)
			row.Entries, row.Size = p.Num(src.Entries), sizeText(cat, src.Size)
		}
		switch {
		case src.Error != "":
			row.State = ui.Chip{Kind: "bad", Icon: "warning", Text: cat.T("settings.lists.failed")}
			row.Error = reasonText(cat, src.Error)
		case src.LastSuccess != nil:
			row.State = ui.Chip{Kind: "ok", Text: cat.T("settings.lists.ok")}
		default:
			row.State = ui.Chip{Icon: "clock", Text: cat.T("settings.lists.waiting")}
		}
		v.Rows = append(v.Rows, row)
	}
	return v
}

// reasonText is the sentence of a reason of a failed download; a reason
// the console does not know gets a general one.
func reasonText(cat *ui.Catalog, reason string) string {
	if key := "settings.lists.reason." + reason; cat.Has(key) {
		return cat.T(key)
	}
	return cat.T("settings.lists.failed_other")
}

// sizeText writes a size in bytes, KiB or MiB, rounded up.
func sizeText(cat *ui.Catalog, n int64) string {
	const kib, mib = 1 << 10, 1 << 20
	switch {
	case n >= mib:
		return cat.T("size.mib", "n", cat.Num(int((n+mib-1)/mib)))
	case n >= kib:
		return cat.T("size.kib", "n", cat.Num(int((n+kib-1)/kib)))
	}
	return cat.T("size.bytes", "n", cat.Num(int(n)))
}

// breachedUpdate downloads the lists by link now («Download now»): the
// role admin, refused while the console only shows.
func (h *Handler) breachedUpdate(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "settings.title")
	if !ok {
		return
	}
	switch h.run(w, r, p, pathSettings, func() error { return h.core.AdminBreachedUpdate(r.Context(), p.who) }) {
	case done:
		web.Redirect(w, withNotice(pathSettings, "breached-started"))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

// breachedBanner warns on the overview that a list is out of date; empty
// when none is.
func breachedBanner(cat *ui.Catalog, st *core.BreachedStatus) string {
	if st == nil || st.Off || !st.Stale || st.Entries == 0 { // without a list there is an alert
		return ""
	}
	return cat.T("overview.breached.text")
}

// hoursOf is the value of the field of the refresh interval.
func hoursOf(seconds int64) string { return strconv.FormatInt(seconds/3600, 10) }
