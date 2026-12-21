package admin

// This file: the lock for inactivity in the console (SPEC §34.3–§34.5):
// the list of the accounts and accesses that are locked or lose access
// soon, the tile of the overview, the section of the card with giving
// access back, the access of a person to one application and the limits
// in the group policy of the settings.

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// pathInactivity is the list of the lock for inactivity; it sits under
// the users, whose access it lists. pathRestoreAccess gives an account or
// its access to an application back.
const (
	pathInactivity    = "/users/inactivity"
	pathRestoreAccess = "/users/restore-access"
)

// inactiveKinds are the choices of the kind of lock in the order of the
// page.
var inactiveKinds = []struct{ value, key string }{
	{"", "inactive.kind.all"}, {core.InactiveKindAccount, "inactive.kind.account"}, {core.InactiveKindApp, "inactive.kind.app"},
}

// inactiveStates are the filters of the state in the order of the page.
var inactiveStates = []struct{ value, key string }{
	{"", "inactive.filter.all"}, {core.InactiveSoon, "inactive.filter.soon"}, {core.InactiveLocked, "inactive.filter.locked"},
}

// inactiveNone says why the list is empty, by the filter of the state.
var inactiveNone = map[string]string{
	"": "inactive.none", core.InactiveSoon: "inactive.none_soon", core.InactiveLocked: "inactive.none_locked",
}

// inactiveRow is one account or access of the list.
type inactiveRow struct {
	Account   string
	Href      string
	OpenLabel string
	// What names the whole account or the application.
	What  string
	State ui.Chip
	Date  string
	ISO   string
}

// inactivityPage is the data of the list of the lock for inactivity.
type inactivityPage struct {
	*panelPage
	Crumbs      []crumb
	Kind        string
	State       string
	KindOptions []optionView
	Filters     []filterView
	Rows        []inactiveRow
	// None says why the list is empty; Settings leads the role admin to
	// the limits when no rule is in force.
	None     string
	Settings bool
}

// inactivityHref writes the address of the list with its filters; the
// defaults are left out.
func inactivityHref(kind, state string) string {
	v := url.Values{}
	if kind != "" {
		v.Set("kind", kind)
	}
	if state != "" {
		v.Set("state", state)
	}
	if len(v) == 0 {
		return pathInactivity
	}
	return pathInactivity + "?" + v.Encode()
}

// inactivityQuery reads the filters of the list; false for an address
// the page never links.
func inactivityQuery(in url.Values) (kind, state string, ok bool) {
	kind, state = in.Get("kind"), in.Get("state")
	return kind, state, slices.ContainsFunc(inactiveKinds, func(k struct{ value, key string }) bool { return k.value == kind }) &&
		slices.ContainsFunc(inactiveStates, func(s struct{ value, key string }) bool { return s.value == state })
}

// inactivity is the list of the accounts and accesses locked for
// inactivity or that lose access within the warning period: any role.
func (h *Handler) inactivity(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "inactive.title")
	if !ok {
		return
	}
	kind, state, ok := inactivityQuery(r.URL.Query())
	if !ok || !base.Vault() {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	list, err := h.core.AdminInactivity(r.Context(), base.who, core.InactivityQuery{Kind: kind})
	if errors.Is(err, core.ErrConflict) {
		// The core keeps no lock for inactivity: the page does not exist.
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := inactivityPage{panelPage: base, Kind: kind, State: state}
	p.Crumbs = []crumb{{Href: pathUsers, Text: p.T("users.title")}, {Text: p.T("inactive.title")}}
	for _, k := range inactiveKinds {
		p.KindOptions = append(p.KindOptions, optionView{Value: k.value, Label: p.T(k.key), Checked: k.value == kind})
	}
	counts := map[string]int{"": len(list.Entries)}
	for _, e := range list.Entries {
		counts[e.State]++
	}
	for _, s := range inactiveStates {
		p.Filters = append(p.Filters, filterView{Href: inactivityHref(kind, s.value),
			Label: p.T("users.filter.count", "name", p.T(s.key), "n", p.Num(counts[s.value])), Current: s.value == state})
	}
	titles := h.inactiveTitles(r, base, list.Entries)
	for _, e := range list.Entries {
		if state != "" && e.State != state {
			continue
		}
		p.Rows = append(p.Rows, p.inactiveRow(e, titles))
	}
	switch {
	case len(p.Rows) > 0:
	case !list.On && state != core.InactiveLocked:
		p.None, p.Settings = p.T("inactive.none_off"), p.Admin()
	default:
		p.None = p.T(inactiveNone[state])
	}
	h.render.Render(w, http.StatusOK, "inactivity", p)
}

// inactiveTitles names the applications of the list; without the list of
// applications the page names them by their profile.
func (h *Handler) inactiveTitles(r *http.Request, p *panelPage, list []core.InactiveEntry) map[string]string {
	out := map[string]string{}
	if !slices.ContainsFunc(list, func(e core.InactiveEntry) bool { return e.Kind == core.InactiveKindApp }) {
		return out
	}
	apps, err := h.core.AdminApps(r.Context(), p.who)
	if err != nil {
		h.log.Warn("applications not read for the list of the lock for inactivity", "err", err)
		return out
	}
	for _, a := range apps {
		out[a.Name] = orName(a.Title, a.Name)
	}
	return out
}

// inactiveRow builds one row of the list.
func (p *inactivityPage) inactiveRow(e core.InactiveEntry, titles map[string]string) inactiveRow {
	v := inactiveRow{Account: e.Account, Href: cardHref(e.Account), OpenLabel: p.T("users.open_label", "name", e.Account), Date: "—"}
	v.What = p.T("inactive.what.account")
	if e.Kind == core.InactiveKindApp {
		v.What = orText(titles[e.Profile], e.Profile)
	}
	v.State = inactiveChip(p.panelPage, e.State)
	if e.Date != nil {
		v.Date, v.ISO = p.Catalog().Day(*e.Date, p.Now), ui.ISO(*e.Date)
	}
	return v
}

// inactiveChip is the state of a lock for inactivity.
func inactiveChip(p *panelPage, state string) ui.Chip {
	if state == core.InactiveLocked {
		return ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("inactive.state.locked")}
	}
	return ui.Chip{Kind: "warn", Icon: "clock", Text: p.T("inactive.state.soon")}
}

// inactiveTileView is the tile of the overview.
type inactiveTileView struct {
	Soon, Locked         string
	SoonHref, LockedHref string
	// Bad marks accounts or accesses locked.
	Bad bool
}

// inactiveTile fills the tile of the overview; nil while no rule is in
// force and nothing is locked.
func inactiveTile(p *panelPage, in *core.OverviewInactive) *inactiveTileView {
	if in == nil || !p.Vault() {
		return nil
	}
	return &inactiveTileView{Soon: p.T("overview.inactive.soon", "n", p.Num(in.Soon)), Locked: p.T("overview.inactive.locked", "n", p.Num(in.Locked)),
		SoonHref: inactivityHref("", core.InactiveSoon), LockedHref: inactivityHref("", core.InactiveLocked), Bad: in.Locked > 0}
}

// cardInactiveView is one lock for inactivity on the card of an account.
type cardInactiveView struct {
	What string
	Chip ui.Chip
	// Text says when the lock was set or comes.
	Text string
	ISO  string
	// Note says who gives the access back.
	Note string
	// Restore offers giving the access back; Profile is its application,
	// Label the name of the button for a screen reader.
	Restore bool
	Profile string
	Label   string
}

// inactivity fills the section of the lock for inactivity of a card; an
// operator gives an account with a role in the console back only through
// an administrator (SPEC §34.4).
func (p *userPage) inactivity(card *core.UserCard) {
	cat := p.Catalog()
	for _, e := range card.Inactivity {
		v := cardInactiveView{What: p.T("inactive.what.account"), Chip: inactiveChip(p.panelPage, e.State)}
		if e.Kind == core.InactiveKindApp {
			v.What, v.Profile = p.T("user.inactive.app", "app", e.Profile), e.Profile
		}
		if e.Date != nil {
			v.ISO = ui.ISO(*e.Date)
			v.Text = p.T("user.inactive.soon", "date", cat.Day(*e.Date, p.Now))
			if e.State == core.InactiveLocked {
				v.Text = p.T("user.inactive.locked", "date", cat.Day(*e.Date, p.Now))
			}
		}
		if e.State == core.InactiveLocked && p.Operator() {
			switch {
			case e.Kind == core.InactiveKindAccount && card.PanelRole != "" && !p.Admin():
				v.Note = p.T("user.inactive.admin_only")
			default:
				v.Restore = true
				v.Label = p.T("user.inactive.restore_label", "what", v.What)
			}
		}
		if e.State == core.InactiveLocked && e.Kind == core.InactiveKindApp && e.Restore == core.RestoreSelf {
			v.Note = p.T("user.inactive.self")
		}
		p.Inactivity = append(p.Inactivity, v)
	}
}

// restoreAccess gives an account or its access to an application back
// after a lock for inactivity (SPEC §34.4).
func (h *Handler) restoreAccess(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "users.title")
	if !ok {
		return
	}
	account, ok := accountField(r)
	profile := r.PostForm.Get("profile")
	if !ok || (profile != "" && !profileOK(profile)) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	// Without own passwords there is no lock for inactivity.
	if !p.Vault() {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	back := cardHref(account)
	switch h.run(w, r, p, back, func() error { return h.core.AdminRestoreAccess(r.Context(), p.who, account, profile) }) {
	case done:
		web.Redirect(w, withNotice(back, "access-restored"))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

// inactiveAccess is the access chip of a person whose access to the
// application app was taken away for inactivity; chip otherwise.
func inactiveAccess(cat *ui.Catalog, u *core.User, app string, chip ui.Chip) ui.Chip {
	if chip.Kind == "ok" && app != "" && slices.Contains(u.InactiveApps, app) {
		return ui.Chip{Kind: "bad", Text: cat.T("users.access.inactive_app")}
	}
	return chip
}

// Names of the fields of the lock for inactivity in the group policy.
const (
	fieldInactiveAccount = "inactive_lock_after"
	fieldInactiveApp     = "app_inactive_after"
	fieldInactiveWarning = "inactive_warning"
)

// inactiveOn reports settings that describe the lock for inactivity.
func inactiveOn(pol *core.PolicySettings) bool { return pol != nil && pol.Inactivity.MaxS > 0 }

// inactiveFields are the fields of the lock for inactivity in the group
// policy (SPEC §34.5); 0 turns a limit or the warning off.
func (f settingFields) inactiveFields(pol *core.PolicySettings, form settingsForm) []settingView {
	in, p := pol.Inactivity, f.p
	days := p.T("settings.unit.days")
	most := int(in.MaxS / daySeconds)
	account := f.number("settings.inactive_lock_after.", fieldInactiveAccount, f.offText(in.AccountS), form.inactiveAccount, 0, most, days)
	app := f.number("settings.app_inactive_after.", fieldInactiveApp, f.offText(in.AppS), form.inactiveApp, 0, most, days)
	warning := f.number("settings.inactive_warning.", fieldInactiveWarning, f.offText(in.WarningS), form.inactiveWarning, 0, int(in.MaxWarningS/daySeconds), days)
	return []settingView{account, app, warning}
}

// offText writes a limit of the lock for inactivity in force.
func (f settingFields) offText(seconds int64) string {
	if seconds <= 0 {
		return f.p.T("settings.inactive.off")
	}
	return f.p.Catalog().Span(time.Duration(seconds) * time.Second)
}

// inactiveWith is the lock for inactivity the values saved in the
// console would make.
func inactiveWith(in core.InactivitySettings, o core.PolicyOverride) core.InactivitySettings {
	in.AccountS, in.AppS, in.WarningS = in.ConfiguredAccountS, in.ConfiguredAppS, in.ConfiguredWarningS
	if o.InactiveLockAfter != nil {
		in.AccountS = *o.InactiveLockAfter
	}
	if o.AppInactiveAfter != nil {
		in.AppS = *o.AppInactiveAfter
	}
	if o.InactiveWarning != nil {
		in.WarningS = *o.InactiveWarning
	}
	return in
}

// inactive turns the fields of the lock for inactivity into the values
// the storage keeps: 0 (off) or within the bounds of the core.
func (f settingsForm) inactive(pol *core.PolicySettings, out *core.PolicyOverride, num func(name, value string, minValue, maxValue int) int, bad map[string]bool) {
	in, st := pol.Inactivity, pol.Stored
	limit := func(name, value string, lo, hi int64) int64 {
		n := int64(num(name, value, 0, int(hi/daySeconds)))
		if n != 0 && n*daySeconds < lo {
			bad[name] = true
		}
		return n
	}
	out.InactiveLockAfter = pickDays(limit(fieldInactiveAccount, f.inactiveAccount, in.MinS, in.MaxS), in.AccountS, in.ConfiguredAccountS, st.InactiveLockAfter)
	out.AppInactiveAfter = pickDays(limit(fieldInactiveApp, f.inactiveApp, in.MinS, in.MaxS), in.AppS, in.ConfiguredAppS, st.AppInactiveAfter)
	out.InactiveWarning = pickDays(limit(fieldInactiveWarning, f.inactiveWarning, in.MinWarningS, in.MaxWarningS), in.WarningS, in.ConfiguredWarningS, st.InactiveWarning)
}
