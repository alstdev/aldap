package admin

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// blockView is one block set here.
type blockView struct {
	Name    string
	Href    string
	Reason  string
	By      string
	Since   string
	ISO     string
	Until   string
	Details string
}

// locksPage is the data of the page of locks and blocks (SPEC §21.3)
// with the protection of the sign-ins (SPEC §29.9).
type locksPage struct {
	*panelPage
	Locks []lockView
	// ShowBlocks is false without a storage: blocks are kept there.
	ShowBlocks bool
	Blocks     []blockView
	Guard      guardView
	Form       lockForm
	Suspects   []suspectView
}

// handSources set the locks made by hand: their reason was written by an
// administrator.
var handSources = map[string]bool{"panel": true, "api": true, "tui": true}

func (h *Handler) locks(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "locks.title")
	if !ok {
		return
	}
	h.locksPage(w, r, base, nil, http.StatusOK)
}

// locksPage writes the page of locks; form is the refused form of a lock
// by hand, nil for the form the address of the page fills in.
func (h *Handler) locksPage(w http.ResponseWriter, r *http.Request, base *panelPage, form *lockForm, status int) {
	locks, err := h.core.AdminLocks(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	guard, err := h.core.AdminGuard(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	suspects, err := h.core.AdminIndicators(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := locksPage{panelPage: base, ShowBlocks: true}
	cat := p.Catalog()
	p.Guard = guardOf(cat, guard, p.Now)
	if form != nil {
		p.Form = *form
	} else {
		p.Form = lockFormOf(cat, r)
	}
	sortSuspects(suspects)
	for _, in := range suspects {
		p.Suspects = append(p.Suspects, suspectOf(cat, in, p.Now))
	}
	for _, l := range locks {
		v := lockOf(cat, l, p.Now)
		v.Summary = "—"
		switch {
		case l.Failures > 0:
			v.Summary = p.N("locks.failures", l.Failures)
		case l.Reason != "" && handSources[l.Source]:
			// The reason an administrator wrote; a detector writes a code.
			v.Summary = l.Reason
		}
		p.Locks = append(p.Locks, v)
	}
	blocks, err := h.core.AdminBlocks(r.Context(), base.who)
	switch {
	case errors.Is(err, core.ErrConflict):
		p.ShowBlocks = false
	case err != nil:
		h.refused(w, r, err)
		return
	}
	for _, b := range blocks {
		v := blockView{Name: b.Account, Reason: b.Reason, By: b.By, ISO: ui.ISO(b.Created), Since: cat.DayTime(b.Created, p.Now), Until: p.T("locks.blocks.forever")}
		if b.DN != "" {
			v.Href = cardHref(b.DN)
		}
		if b.Until != nil {
			v.Until = cat.DayTime(*b.Until, p.Now)
		}
		p.Blocks = append(p.Blocks, v)
	}
	h.render.Render(w, status, "locks", p)
}

// eventsShown is how many of the newest events the page shows.
const eventsShown = 200

// eventGroups are the filters of the page of events: a name of the
// address and the event types behind it.
var eventGroups = []struct {
	value, key string
	types      []string
}{
	{"", "events.show.all", nil},
	{"sign-ins", "events.show.signins", []string{"bind_ok", "bind_fail", "bind_blocked", "web_login_ok", "web_login_fail", "web_blocked"}},
	{"blocks", "events.show.blocks", []string{"lock", "unlock", "local_block_set", "local_block_removed", "lockdown", "rate_limited", "tarpit"}},
	{"attacks", "events.show.attacks", []string{"attack_start", "attack_summary", "attack_end", "recon", "anomaly", "honeytoken"}},
	{"passwords", "events.show.passwords", []string{"password_set", "password_changed", "password_captured", "password_link_created", "password_link_used",
		"password_link_revoked", "totp_enrolled", "totp_reset", "totp_merged", "self_enrolled", "console_password_set", "console_password_removed"}},
	{"administrators", "events.show.admins", []string{"admin_action", "settings_changed", "dir_changed", "dir_import", "api_call", "sync_held", "sync_approved", "sync_rejected", "sync_expiry_warning"}},
	{"service", "events.show.service", []string{"startup", "shutdown", "config_reload", "insecure_config", "upstream_down", "upstream_up", "upstream_service_bind_suspended",
		"stale_served", "replica_synced", "replica_sync_failed", "cert_expiring", "cert_renewed", "store_locked", "store_unlocked", "store_keys_migrated",
		"store_backup_done", "store_backup_failed"}},
}

// eventRow is one row of the page of events.
type eventRow struct {
	eventView
	App string
}

// eventsPage is the data of the page of events (SPEC §21.3).
type eventsPage struct {
	*panelPage
	Filters []filterView
	Events  []eventRow
	Note    string
}

func (h *Handler) events(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "events.title")
	if !ok {
		return
	}
	show := r.URL.Query().Get("show")
	p := eventsPage{panelPage: base}
	q := core.EventQuery{Limit: eventsShown}
	known := false
	for _, g := range eventGroups {
		href := pathEvents
		if g.value != "" {
			href += "?" + url.Values{"show": {g.value}}.Encode()
		}
		p.Filters = append(p.Filters, filterView{Href: href, Label: p.T(g.key), Current: g.value == show})
		if g.value == show {
			known, q.Types = true, g.types
		}
	}
	if !known {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	list, err := h.core.AdminEvents(r.Context(), base.who, q)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	cat := p.Catalog()
	for i := len(list) - 1; i >= 0; i-- {
		p.Events = append(p.Events, eventRow{eventView: eventOf(cat, list[i], p.Now), App: list[i].Profile})
	}
	if len(list) >= eventsShown {
		p.Note = p.N("events.newest", eventsShown)
	}
	h.render.Render(w, http.StatusOK, "events", p)
}

// appRow is one application on its page.
type appRow struct {
	appView
	Protocol  string
	Directory string
	Base      string
	Copy      string
	// Local reports own passwords: only such an application has a
	// transition period.
	Local bool
	// Date is the end of the transition period as the value of a date
	// field; Stored reports a date set here, not in the configuration.
	Date   string
	Stored bool
	// DateError marks a date that was refused.
	DateError string
	Label     string
	// Sync offers the update of the directory copy now; SyncLabel names
	// the application for the button.
	Sync      bool
	SyncLabel string
}

// appsPage is the data of the page of applications (SPEC §21.3).
type appsPage struct {
	*panelPage
	Apps []appRow
	// Dates is true when some application has a transition period the
	// administrator may change.
	Dates bool
}

var cacheKeys = map[string]string{"replica": "apps.copy.replica", "ttl": "apps.copy.ttl", "none": "apps.copy.none"}

func (h *Handler) apps(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "apps.title")
	if !ok {
		return
	}
	h.appsPage(w, r, base, "", http.StatusOK)
}

// appsPage writes the page of applications; refused names the
// application whose date was not accepted.
func (h *Handler) appsPage(w http.ResponseWriter, r *http.Request, base *panelPage, refused string, status int) {
	list, err := h.core.AdminApps(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := appsPage{panelPage: base}
	cat := p.Catalog()
	for _, a := range list {
		row := appRow{appView: appOf(cat, a, p.Now), Protocol: a.Transport, Directory: a.Upstream, Base: a.VirtualBase, Copy: a.Cache,
			Label: p.T("apps.date.label", "app", a.Name)}
		if key, ok := cacheKeys[a.Cache]; ok {
			row.Copy = p.T(key)
		}
		if a.Cache == "replica" && p.Operator() {
			row.Sync, row.SyncLabel = true, p.T("apps.copy.sync_label", "app", a.Name)
		}
		if t := a.Transition; t != nil && a.Auth == "local" {
			row.Local, row.Stored = true, t.Overridden
			if t.Until != nil {
				row.Date = dateValue(*t.Until)
			}
			p.Dates = p.Dates || (p.Vault() && p.Admin())
		}
		if a.Name == refused {
			row.DateError = p.T("apps.date.error")
			if v := r.PostForm.Get("until"); len(v) <= len(dateLayout) {
				row.Date = v
			}
		}
		p.Apps = append(p.Apps, row)
	}
	h.render.Render(w, status, "apps", p)
}

// adminView is one administrator from the directory.
type adminView struct {
	Name string
	// Access is shown when the account is not active.
	Access *ui.Chip
	App    string
	// Password says whether the console password was set, or names the
	// link this administrator signs in with first.
	Password string
	// Last is the last sign-in to the console, ISO its machine form.
	Last, ISO string
	// Label names the administrator for the button that creates a link.
	Label string
}

// roleView is the section of one role on the page of administrators.
type roleView struct {
	ID, Title string
	Admins    []adminView
}

// lostView is an account that lost its role and keeps data here
// (SPEC §32.3).
type lostView struct {
	Name, Role, What string
	When, ISO        string
	Deletes          string
}

// adminsPage is the data of the page of administrators (SPEC §21.3,
// §32.3).
type adminsPage struct {
	*panelPage
	Roles []roleView
	Lost  []lostView
	// LostTitle heads the section of the lost accounts.
	LostTitle string
	// Passwords: the console asks for console passwords (vault and
	// standalone).
	Passwords bool
	// Created is the link this request created, shown once.
	Created *linkView
}

// roleOrder is the order of the sections of the page of administrators,
// with the key of each heading and the id of its element.
var roleOrder = []struct{ role, key, id string }{
	{core.RoleAdmin, "admins.section.admin", "ad-h"},
	{core.RoleOperator, "admins.section.operator", "op-h"},
	{core.RoleViewer, "admins.section.viewer", "vw-h"},
}

// lostKeys name what happened to an account that lost its role.
var lostKeys = map[string]string{
	core.LostDisabled: "admins.lost.what.disabled",
	core.LostExpired:  "admins.lost.what.expired",
	core.LostGone:     "admins.lost.what.gone",
}

func (h *Handler) admins(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "admins.title")
	if !ok {
		return
	}
	h.adminsPage(w, r, base, nil)
}

// adminsPage writes the page of administrators, with a link this
// request created.
func (h *Handler) adminsPage(w http.ResponseWriter, r *http.Request, base *panelPage, link *core.Link) {
	// Without a storage or role groups the core answers empty lists.
	list, err := h.core.AdminAdmins(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	lost, err := h.core.AdminLostAdmins(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := adminsPage{panelPage: base}
	if link != nil {
		h.consoleLink(link)
		p.Created = linkOf(base, "admins.link.title", "admins.link.hint", link, pathAdmins)
	}
	for _, a := range list {
		if a.ConsolePasswordApplies {
			p.Passwords = true
		}
	}
	p.Roles = roleViews(&p, list)
	cat := p.Catalog()
	for _, l := range lost {
		p.Lost = append(p.Lost, lostOf(&p, l))
	}
	p.LostTitle = p.T("admins.lost.title", "n", cat.Num(len(p.Lost)))
	h.render.Render(w, http.StatusOK, "admins", p)
}

// roleViews groups the administrators by role, in the order of the
// roles; a role the console does not know comes last under its name.
func roleViews(p *adminsPage, list []core.Admin) []roleView {
	cat := p.Catalog()
	byRole := map[string][]adminView{}
	var others []string
	for _, a := range list {
		if _, ok := byRole[a.Role]; !ok && !knownRole(a.Role) {
			others = append(others, a.Role)
		}
		byRole[a.Role] = append(byRole[a.Role], adminOf(p, a))
	}
	var out []roleView
	for _, o := range roleOrder {
		if rows := byRole[o.role]; len(rows) != 0 {
			out = append(out, roleView{ID: o.id, Title: p.T(o.key, "n", cat.Num(len(rows))), Admins: rows})
		}
	}
	for i, role := range others {
		// A role the console does not know: its name as the core gives it.
		rows := byRole[role]
		out = append(out, roleView{ID: fmt.Sprintf("rl-%d", i), Title: p.T("admins.section.unknown", "role", role, "n", cat.Num(len(rows))), Admins: rows})
	}
	return out
}

// adminOf is the row of an administrator.
func adminOf(p *adminsPage, a core.Admin) adminView {
	cat := p.Catalog()
	v := adminView{Name: a.Account, App: p.T("admins.app.none"), Last: p.T("admins.last.never"), Label: p.T("admins.link.label", "name", a.Account)}
	if c := accessChip(cat, &core.User{Access: a.Access, Blocked: a.Blocked}, p.Now); c.Kind != "ok" {
		v.Access = &c
	}
	switch {
	case a.TOTPOrigin == originLink:
		v.App = p.T("users.app.connected")
	case a.TOTP:
		v.App = p.T("admins.app.self")
	}
	linkText := ""
	if a.Link != nil {
		linkText = p.T("admins.app.link", "time", cat.ClockOrDay(a.Link.Expires, p.Now))
	}
	switch {
	case !p.Passwords:
		// Without console passwords the link connects the app.
		if linkText != "" && a.TOTPOrigin != originLink {
			v.App = linkText
		}
	case linkText != "":
		v.Password = linkText
	case a.ConsolePassword != nil:
		v.Password = p.T("admins.password.set")
	default:
		v.Password = p.T("console.password.none")
	}
	if t := a.LastConsole; t != nil {
		v.ISO = t.UTC().Format(time.RFC3339)
		v.Last = lastConsole(cat, *t, p.Now)
	}
	return v
}

// lostOf is the row of an account that lost its role.
func lostOf(p *adminsPage, l core.LostAdmin) lostView {
	cat := p.Catalog()
	v := lostView{Name: l.Account, Role: l.Role, When: cat.DayYear(l.Since), ISO: l.Since.UTC().Format(time.RFC3339), Deletes: "—"}
	if key, ok := roleKeys[l.Role]; ok {
		v.Role = p.T(key)
	}
	switch key, ok := lostKeys[l.State]; {
	case ok:
		v.What = p.T(key)
	case l.State == core.LostActive && l.Group != "":
		v.What = p.T("admins.lost.what.group", "group", l.Group)
	case l.State == core.LostActive:
		v.What = p.T("admins.lost.what.role")
	default:
		v.What = p.T("admins.lost.what.unchecked")
	}
	if l.Deletes != nil {
		v.Deletes = cat.DayYear(*l.Deletes)
	}
	return v
}

// knownRole tells a role that has its own section.
func knownRole(role string) bool {
	_, ok := roleKeys[role]
	return ok
}

// lastConsole writes the last sign-in to the console: the time for
// today, the date for another day.
func lastConsole(cat *ui.Catalog, t, now time.Time) string {
	ty, tm, td := t.Local().Date()
	if ny, nm, nd := now.Local().Date(); ty == ny && tm == nm && td == nd {
		return cat.T("admins.last.today", "time", cat.Clock(t))
	}
	return cat.Day(t, now)
}
