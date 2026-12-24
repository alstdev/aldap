package admin

// This file: the age of passwords in the console (SPEC §31.9): the list
// of the passwords whose age ends soon or ended, that must be changed or
// that were found in the list of breached passwords, the tiles of the
// overview, the limits in the group policy of the settings and the
// session whose console password is past its age or must be changed,
// which opens the page of the own console sign-in only.

import (
	"errors"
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

// pathPasswordAge is the list of the age of passwords; it sits under the
// users, whose passwords it lists.
const pathPasswordAge = "/users/password-age"

// daySeconds is one day in seconds, the unit of the fields of the age.
const daySeconds int64 = 24 * 60 * 60

// Filters of the list by the state of the age and the marks.
const (
	ageStateAll        = ""
	ageStateExpiring   = "expiring"
	ageStateExpired    = "expired"
	ageStateMustChange = "must_change"
	ageStateBreached   = "breached"
)

// ageKinds are the choices of the kind of password in the order of the
// page.
var ageKinds = []struct{ value, key string }{
	{"", "age.kind.all"}, {core.AgeKindMain, "age.kind.main"}, {core.AgeKindConsole, "age.kind.console"}, {core.AgeKindApp, "age.kind.app"},
}

// ageStates are the filters of the state in the order of the page.
var ageStates = []struct{ value, key string }{
	{ageStateAll, "age.filter.all"}, {ageStateExpiring, "age.filter.expiring"}, {ageStateExpired, "age.filter.expired"},
	{ageStateMustChange, "age.filter.must_change"}, {ageStateBreached, "age.filter.breached"},
}

// ageNone says why the list is empty, by the filter of the state.
var ageNone = map[string]string{
	ageStateAll: "age.none", ageStateExpiring: "age.none_expiring", ageStateExpired: "age.none_expired",
	ageStateMustChange: "age.none_must_change", ageStateBreached: "age.none_breached",
}

// ageRow is one password of the list.
type ageRow struct {
	Account   string
	Href      string
	OpenLabel string
	// Kind names the password; App is the application of a password of
	// an application.
	Kind string
	App  string
	// State is the state of the age, if any; Breached marks a password
	// found in the list of breached passwords.
	State    *ui.Chip
	Breached *ui.Chip
	Date     string
	ISO      string
}

// ageEntry is one password of the list; due marks one whose age ends
// within the warning period, ended or that must be changed, the others
// are listed for the mark of the list of breached passwords only.
type ageEntry struct {
	core.PasswordExpiry
	due bool
}

// agePage is the data of the list of the age of passwords.
type agePage struct {
	*panelPage
	Crumbs []crumb
	// Kind and State are the filters; KindOptions the choices of the kind.
	Kind        string
	State       string
	KindOptions []optionView
	Filters     []filterView
	Rows        []ageRow
	// None says why the list is empty; Settings leads the role admin to
	// the limits when none is set.
	None     string
	Settings bool
}

// ageHref writes the address of the list with its filters; the defaults
// are left out.
func ageHref(kind, state string) string {
	v := url.Values{}
	if kind != "" {
		v.Set("kind", kind)
	}
	if state != "" {
		v.Set("state", state)
	}
	if len(v) == 0 {
		return pathPasswordAge
	}
	return pathPasswordAge + "?" + v.Encode()
}

// ageQuery reads the filters of the list; false for an address the page
// never links.
func ageQuery(in url.Values) (kind, state string, ok bool) {
	kind, state = in.Get("kind"), in.Get("state")
	known := false
	for _, k := range ageKinds {
		known = known || k.value == kind
	}
	for _, s := range ageStates {
		if s.value == state {
			return kind, state, known
		}
	}
	return kind, state, false
}

// passwordAge is the list of the passwords whose age ends soon or ended:
// any role, own passwords only.
func (h *Handler) passwordAge(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "age.title")
	if !ok {
		return
	}
	kind, state, ok := ageQuery(r.URL.Query())
	if !ok || !base.Vault() {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	list, err := h.core.AdminPasswordExpiry(r.Context(), base.who, core.ExpiryQuery{Kind: kind})
	if errors.Is(err, core.ErrConflict) {
		// The core has no own passwords: the page does not exist.
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	if err != nil {
		h.refused(w, r, err)
		return
	}
	entries := make([]ageEntry, 0, len(list.Passwords))
	for _, e := range list.Passwords {
		entries = append(entries, ageEntry{PasswordExpiry: e, due: true})
	}
	// The passwords found in the list of breached passwords are listed
	// whatever their age: the core counts them for every account.
	if list.Breached > 0 {
		marked, err := h.core.AdminPasswordExpiry(r.Context(), base.who, core.ExpiryQuery{Kind: kind, Breached: true})
		if err != nil {
			h.refused(w, r, err)
			return
		}
		entries = mergeBreached(entries, marked.Passwords)
	}
	p := agePage{panelPage: base, Kind: kind, State: state}
	p.Crumbs = []crumb{{Href: pathUsers, Text: p.T("users.title")}, {Text: p.T("age.title")}}
	for _, k := range ageKinds {
		p.KindOptions = append(p.KindOptions, optionView{Value: k.value, Label: p.T(k.key), Checked: k.value == kind})
	}
	counts := map[string]int{ageStateAll: len(entries)}
	for _, e := range entries {
		counts[ageStateOf(e)]++
		if e.Breached {
			counts[ageStateBreached]++
		}
	}
	for _, s := range ageStates {
		p.Filters = append(p.Filters, filterView{Href: ageHref(kind, s.value),
			Label: p.T("users.filter.count", "name", p.T(s.key), "n", p.Num(counts[s.value])), Current: s.value == state})
	}
	titles := h.appTitles(r, base, entries)
	for _, e := range entries {
		if !e.listed(state) {
			continue
		}
		p.Rows = append(p.Rows, p.ageRow(e, titles))
	}
	switch {
	case len(p.Rows) > 0:
	case !list.On && state != ageStateMustChange && state != ageStateBreached:
		p.None, p.Settings = p.T("age.none_off"), p.Admin()
	default:
		p.None = p.T(ageNone[state])
	}
	h.render.Render(w, http.StatusOK, "password_age", p)
}

// ageStateOf is the filter of the state a password of the list falls
// under; a password listed for the mark of the list of breached
// passwords only falls under none.
func ageStateOf(e ageEntry) string {
	if !e.due {
		return "-"
	}
	switch e.State {
	case core.AgeExpired:
		return ageStateExpired
	case core.AgeMustChange:
		return ageStateMustChange
	case core.AgeDate:
		return ageStateExpiring
	}
	return "-"
}

// listed reports a password the filter of the state keeps.
func (e ageEntry) listed(state string) bool {
	switch state {
	case ageStateAll:
		return true
	case ageStateBreached:
		return e.Breached
	}
	return ageStateOf(e) == state
}

// mergeBreached adds to the list the passwords found in the list of
// breached passwords that it lacks, in the order of the core: the
// earliest end first, the passwords without a limit last.
func mergeBreached(entries []ageEntry, marked []core.PasswordExpiry) []ageEntry {
	key := func(e core.PasswordExpiry) string { return e.Account + "\x00" + e.Kind + "\x00" + e.Profile }
	have := map[string]bool{}
	for _, e := range entries {
		have[key(e.PasswordExpiry)] = true
	}
	for _, e := range marked {
		if !have[key(e)] {
			have[key(e)] = true
			entries = append(entries, ageEntry{PasswordExpiry: e})
		}
	}
	slices.SortStableFunc(entries, func(a, b ageEntry) int {
		switch {
		case a.Date != nil && b.Date == nil:
			return -1
		case a.Date == nil && b.Date != nil:
			return 1
		case a.Date != nil:
			if c := a.Date.Compare(*b.Date); c != 0 {
				return c
			}
		}
		if c := strings.Compare(a.Account, b.Account); c != 0 {
			return c
		}
		return strings.Compare(a.Kind+"/"+a.Profile, b.Kind+"/"+b.Profile)
	})
	return entries
}

// appTitles names the applications of the passwords of applications;
// without the list of applications the page names them by their profile.
func (h *Handler) appTitles(r *http.Request, p *panelPage, list []ageEntry) map[string]string {
	out := map[string]string{}
	if !slices.ContainsFunc(list, func(e ageEntry) bool { return e.Kind == core.AgeKindApp }) {
		return out
	}
	apps, err := h.core.AdminAppNames(r.Context(), p.who)
	if err != nil {
		h.log.Warn("applications not read for the list of the age of passwords", "err", err)
		return out
	}
	for _, a := range apps {
		out[a.Name] = orName(a.Title, a.Name)
	}
	return out
}

// ageRow builds one row of the list.
func (p *agePage) ageRow(e ageEntry, titles map[string]string) ageRow {
	v := ageRow{Account: e.Account, Href: cardHref(e.Account), OpenLabel: p.T("users.open_label", "name", e.Account), Date: "—"}
	switch e.Kind {
	case core.AgeKindMain:
		v.Kind = p.T("age.kind.main_one")
	case core.AgeKindConsole:
		v.Kind = p.T("age.kind.console_one")
	default:
		v.Kind, v.App = p.T("age.kind.app_one"), orText(titles[e.Profile], e.Profile)
	}
	switch {
	case e.State == core.AgeExpired:
		v.State = &ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("age.state.expired")}
	case e.State == core.AgeMustChange:
		v.State = &ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("age.state.must_change")}
	case e.State == core.AgeDate && e.due:
		v.State = &ui.Chip{Kind: "warn", Icon: "clock", Text: p.T("age.state.expiring")}
	case e.State != core.AgeDate:
		v.State = &ui.Chip{Text: p.T("age.state.never")}
	}
	if e.Breached {
		v.Breached = &ui.Chip{Kind: "warn", Icon: "warning", Text: p.T("user.password.breached")}
	}
	if e.Date != nil {
		v.Date, v.ISO = p.Catalog().Day(*e.Date, p.Now), ui.ISO(*e.Date)
	}
	return v
}

// ageView is the tile of the overview.
type ageView struct {
	Expiring, Expired string
	// Bad marks passwords whose age ended.
	Bad bool
}

// ageTile fills the tile of the overview; nil without a limit.
func ageTile(p *panelPage, a *core.OverviewAge) *ageView {
	if a == nil || !p.Vault() {
		return nil
	}
	return &ageView{Expiring: p.T("overview.age.expiring", "n", p.Num(a.Expiring)), Expired: p.T("overview.age.expired", "n", p.Num(a.Expired)),
		Bad: a.Expired > 0}
}

// marksView is the tile of the overview with the passwords that must be
// changed and those found in the list of breached passwords; each count
// leads to the list with its filter.
type marksView struct {
	MustChange, Breached         string
	MustChangeHref, BreachedHref string
	// Bad marks passwords that must be changed.
	Bad bool
}

// marksTile fills the tile of the marks; nil without own passwords or
// while no password is marked.
func marksTile(p *panelPage, m *core.OverviewMarks) *marksView {
	if m == nil || !p.Vault() || m.MustChange+m.Breached == 0 {
		return nil
	}
	return &marksView{MustChange: p.T("overview.marks.must_change", "n", p.Num(m.MustChange)), Breached: p.T("overview.marks.breached", "n", p.Num(m.Breached)),
		MustChangeHref: ageHref("", ageStateMustChange), BreachedHref: ageHref("", ageStateBreached), Bad: m.MustChange > 0}
}

// Names of the fields of the age in the group policy.
const (
	fieldMaxAge        = "max_age"
	fieldConsoleMaxAge = "console_max_age"
	fieldExpireWarning = "expire_warning"
)

// ageOn reports settings that describe the age of passwords.
func ageOn(pol *core.PolicySettings) bool { return pol != nil && pol.Age.MaxMaxS > 0 }

// daysOf is the value of a field of the age.
func daysOf(seconds int64) string { return strconv.FormatInt(seconds/daySeconds, 10) }

// limitText writes a limit of the age in force.
func (f settingFields) limitText(seconds int64) string {
	if seconds <= 0 {
		return f.p.T("settings.age.none")
	}
	return f.p.Catalog().Span(time.Duration(seconds) * time.Second)
}

// ageFields are the fields of the age of passwords in the group policy;
// a limit that is on carries the warning (SPEC §31.9).
func (f settingFields) ageFields(pol *core.PolicySettings, form settingsForm) []settingView {
	a, p := pol.Age, f.p
	days := p.T("settings.unit.days")
	most := int(a.MaxMaxS / daySeconds)
	limit := f.number("settings.max_age.", fieldMaxAge, f.limitText(a.MaxS), form.maxAge, 0, most, days)
	console := f.number("settings.console_max_age.", fieldConsoleMaxAge, f.limitText(a.ConsoleMaxS), form.consoleMaxAge, 0, most, days)
	warning := f.number("settings.expire_warning.", fieldExpireWarning, f.limitText(a.WarningS), form.expireWarning,
		int((a.MinWarningS+daySeconds-1)/daySeconds), int(a.MaxWarningS/daySeconds), days)
	for _, w := range pol.Warnings {
		switch w {
		case core.WarningMaxAge:
			limit.Warning = p.T("settings.age.warning")
		case core.WarningConsoleMaxAge:
			console.Warning = p.T("settings.age.warning")
		}
	}
	return []settingView{limit, console, warning}
}

// ageWith is the age the values saved in the console would make.
func ageWith(a core.AgeSettings, o core.PolicyOverride) core.AgeSettings {
	a.MaxS, a.ConsoleMaxS, a.WarningS = a.ConfiguredMaxS, a.ConfiguredConsoleMaxS, a.ConfiguredWarningS
	if o.MaxAge != nil {
		a.MaxS = *o.MaxAge
	}
	if o.ConsoleMaxAge != nil {
		a.ConsoleMaxS = *o.ConsoleMaxAge
	}
	if o.ExpireWarning != nil {
		a.WarningS = *o.ExpireWarning
	}
	return a
}

// pickDays decides what the storage keeps for a value of the age given
// in days, as pick does.
func pickDays(days, effectiveS, configuredS int64, stored *int64) *int64 {
	switch {
	case days == effectiveS/daySeconds:
		return stored
	case days*daySeconds == configuredS:
		return nil
	}
	s := days * daySeconds
	return &s
}

// age turns the fields of the age into the values the storage keeps. A
// limit is 0 or within the bounds of the core.
func (f settingsForm) age(pol *core.PolicySettings, out *core.PolicyOverride, num func(name, value string, minValue, maxValue int) int, bad map[string]bool) {
	a, st := pol.Age, pol.Stored
	limit := func(name, value string) int64 {
		n := int64(num(name, value, 0, int(a.MaxMaxS/daySeconds)))
		if n != 0 && n*daySeconds < a.MinMaxS {
			bad[name] = true
		}
		return n
	}
	out.MaxAge = pickDays(limit(fieldMaxAge, f.maxAge), a.MaxS, a.ConfiguredMaxS, st.MaxAge)
	out.ConsoleMaxAge = pickDays(limit(fieldConsoleMaxAge, f.consoleMaxAge), a.ConsoleMaxS, a.ConfiguredConsoleMaxS, st.ConsoleMaxAge)
	warning := int64(num(fieldExpireWarning, f.expireWarning, int((a.MinWarningS+daySeconds-1)/daySeconds), int(a.MaxWarningS/daySeconds)))
	out.ExpireWarning = pickDays(warning, a.WarningS, a.ConfiguredWarningS, st.ExpireWarning)
}

// restricted reports a session whose console password is past its age
// or must be changed: it opens the page of the own console sign-in only.
func restricted(sess core.SessionInfo) bool { return sess.Step == core.StepSetPassword }

// restrictedKeys say why a restricted session must change the console
// password, by the cause the core gives; an unknown cause reads as an
// ended age.
var restrictedKeys = map[string]string{
	core.CauseExpired: "account.expired", core.CauseAdmin: "account.required_admin", core.CauseBreached: "account.required_breached",
}

// restrictedText says why a restricted session must change the console
// password.
func restrictedText(p *panelPage, cause string) string {
	key, ok := restrictedKeys[cause]
	if !ok {
		key = "account.expired"
	}
	return p.T(key)
}

// restrictedPath reports an address a restricted session opens: the page
// of the own console sign-in, the change of the password and the
// licenses the footer links.
func restrictedPath(path string) bool {
	return path == pathAccount || path == pathAccountPassword || path == pathLicenses
}

// toAccount sends a restricted session to the page of the own console
// sign-in, whatever address it asked for.
func toAccount(w http.ResponseWriter) { web.Redirect(w, pathAccount) }
