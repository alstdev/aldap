package admin

import (
	"errors"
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
	{"passwords", "events.show.passwords", []string{"password_set", "password_changed", "password_link_created", "password_link_used",
		"password_link_revoked", "totp_enrolled", "totp_reset", "self_enrolled"}},
	{"administrators", "events.show.admins", []string{"admin_action", "settings_changed", "api_call", "sync_held", "sync_approved", "sync_rejected"}},
	{"service", "events.show.service", []string{"startup", "shutdown", "config_reload", "insecure_config", "upstream_down", "upstream_up",
		"stale_served", "replica_synced", "replica_sync_failed", "cert_expiring", "cert_renewed", "store_locked", "store_unlocked"}},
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
}

// appsPage is the data of the page of applications (SPEC §21.3).
type appsPage struct {
	*panelPage
	Apps []appRow
}

var cacheKeys = map[string]string{"replica": "apps.copy.replica", "ttl": "apps.copy.ttl", "none": "apps.copy.none"}

func (h *Handler) apps(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "apps.title")
	if !ok {
		return
	}
	list, err := h.core.AdminApps(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := appsPage{panelPage: base}
	cat := p.Catalog()
	for _, a := range list {
		row := appRow{appView: appOf(cat, a, p.Now), Protocol: a.Transport, Directory: a.Upstream, Base: a.VirtualBase, Copy: a.Cache}
		if key, ok := cacheKeys[a.Cache]; ok {
			row.Copy = p.T(key)
		}
		p.Apps = append(p.Apps, row)
	}
	h.render.Render(w, http.StatusOK, "apps", p)
}

// adminView is one administrator from the directory.
type adminView struct {
	Name   string
	Role   string
	Access ui.Chip
	App    string
}

// adminsPage is the data of the page of administrators (SPEC §21.3).
type adminsPage struct {
	*panelPage
	Admins []adminView
}

func (h *Handler) admins(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "admins.title")
	if !ok {
		return
	}
	// Without a storage or role groups the core answers an empty list.
	list, err := h.core.AdminAdmins(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := adminsPage{panelPage: base}
	cat := p.Catalog()
	for _, a := range list {
		v := adminView{Name: a.Account, Role: a.Role, App: p.T("admins.app.none")}
		if key, ok := roleKeys[a.Role]; ok {
			v.Role = p.T(key)
		}
		v.Access = accessChip(cat, &core.User{Access: a.Access, Blocked: a.Blocked}, p.Now)
		switch {
		case a.TOTP:
			v.App = p.T("users.app.connected")
		case a.Link != nil:
			v.App = p.T("admins.app.link", "time", cat.ClockOrDay(a.Link.Expires, p.Now))
		}
		p.Admins = append(p.Admins, v)
	}
	h.render.Render(w, http.StatusOK, "admins", p)
}

// settingView is one value of the settings page.
type settingView struct {
	Label string
	Value string
	Hint  string
	// Warning says why the value is weaker than recommended.
	Warning string
}

// settingsPage is the data of the settings page (SPEC §21.3).
type settingsPage struct {
	*panelPage
	Policy    []settingView
	Links     []settingView
	Generator []settingView
	Page      []settingView
	// Breached warns that new passwords are not compared with the list
	// of leaked ones.
	Breached string
}

func (h *Handler) settings(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "settings.title")
	if !ok {
		return
	}
	s, err := h.core.AdminSettings(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := settingsPage{panelPage: base}
	// item takes the prefix of the texts of a value: its label and hint.
	item := func(prefix, value string) settingView {
		return settingView{Label: p.T(prefix + "label"), Hint: p.T(prefix + "hint"), Value: value}
	}
	yes := func(b bool) string {
		if b {
			return p.T("settings.yes")
		}
		return p.T("settings.no")
	}
	p.Links = []settingView{item("settings.link.", p.Catalog().Span(time.Duration(s.Link.EffectiveS)*time.Second))}
	if pol := s.Policy; pol != nil && p.Vault() {
		e := pol.Effective
		minLength := item("settings.min_length.", p.N("settings.characters", e.MinLength))
		for _, w := range pol.Warnings {
			switch w {
			case "min_length":
				minLength.Warning = p.T("settings.min_length.warning")
			case "breached_check":
				p.Breached = p.T("settings.breached.warning")
			}
		}
		history := p.T("settings.history.off")
		if e.History > 0 {
			history = p.N("settings.history.count", e.History)
		}
		p.Policy = []settingView{minLength, item("settings.max_length.", p.N("settings.characters", e.MaxLength)),
			item("settings.require_upper.", yes(e.RequireUpper)), item("settings.require_lower.", yes(e.RequireLower)),
			item("settings.require_digit.", yes(e.RequireDigit)), item("settings.require_symbol.", yes(e.RequireSymbol)),
			item("settings.ascii_only.", yes(e.ASCIIOnly)), item("settings.deny_username.", yes(e.DenyUsername)), item("settings.history.", history)}
	}
	if pg := s.Page; pg != nil && p.Vault() {
		e := pg.Effective
		kind := p.T("settings.generator.kind.chars")
		if e.Generator.Kind == "words" {
			kind = p.T("settings.generator.kind.words")
		}
		p.Generator = []settingView{item("settings.generator.kind.", kind), item("settings.generator.words.", p.Num(e.Generator.Words)),
			item("settings.generator.length.", p.N("settings.characters", e.Generator.Length))}
		p.Page = []settingView{item("settings.org_name.", orDash(e.OrgName)), item("settings.support.", orDash(e.SupportContacts))}
	}
	h.render.Render(w, http.StatusOK, "settings", p)
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
