package admin

import (
	"errors"
	"net/http"
	"net/url"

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

// locksPage is the data of the page of locks and blocks (SPEC §21.3).
type locksPage struct {
	*panelPage
	Locks []lockView
	// ShowBlocks is false without a storage: blocks are kept there.
	ShowBlocks bool
	Blocks     []blockView
}

func (h *Handler) locks(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "locks.title")
	if !ok {
		return
	}
	locks, err := h.core.AdminLocks(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := locksPage{panelPage: base, ShowBlocks: true}
	cat := p.Catalog()
	for _, l := range locks {
		v := lockOf(cat, l, p.Now)
		v.Summary = "—"
		if l.Failures > 0 {
			v.Summary = p.N("locks.failures", l.Failures)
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
	h.render.Render(w, http.StatusOK, "locks", p)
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
	Name   string
	Role   string
	Access ui.Chip
	App    string
	// Password says when the console password was set.
	Password string
	// Label names the administrator for the button that creates a link.
	Label string
}

// adminsPage is the data of the page of administrators (SPEC §21.3).
type adminsPage struct {
	*panelPage
	Admins []adminView
	// Passwords: the console asks for console passwords (vault and
	// standalone).
	Passwords bool
	// Created is the link this request created, shown once.
	Created *linkView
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
	// Without a storage or role groups the core answers an empty list.
	list, err := h.core.AdminAdmins(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := adminsPage{panelPage: base}
	if link != nil {
		h.consoleLink(link)
		p.Created = linkOf(base, "admins.link.title", "admins.link.hint", link, pathAdmins)
	}
	cat := p.Catalog()
	for _, a := range list {
		v := adminView{Name: a.Account, Role: a.Role, App: p.T("admins.app.none"), Label: p.T("admins.link.label", "name", a.Account)}
		if key, ok := roleKeys[a.Role]; ok {
			v.Role = p.T(key)
		}
		v.Access = accessChip(cat, &core.User{Access: a.Access, Blocked: a.Blocked}, p.Now)
		switch {
		case a.TOTPOrigin == originLink:
			v.App = p.T("users.app.connected")
		case a.Link != nil:
			v.App = p.T("admins.app.link", "time", cat.ClockOrDay(a.Link.Expires, p.Now))
		case a.TOTP:
			v.App = p.T("admins.app.self")
		}
		if a.ConsolePasswordApplies {
			p.Passwords = true
			v.Password = p.T("console.password.none")
			if a.ConsolePassword != nil {
				v.Password = p.T("console.password.set", "ago", cat.Ago(p.Now.Sub(*a.ConsolePassword)))
			}
		}
		p.Admins = append(p.Admins, v)
	}
	h.render.Render(w, http.StatusOK, "admins", p)
}
