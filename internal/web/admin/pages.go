package admin

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"slices"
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
	// Approvals are the requests of people to confirm a sign-in; shown
	// where an application asks for it or a request waits.
	ShowApprovals bool
	Approvals     []approvalView
}

// approvalView is a request of a person to confirm a sign-in.
type approvalView struct {
	ID, Account, App, Address, Until, ISO, Label string
}

// handSources set the locks made by hand: their reason was written by an
// administrator.
var handSources = map[string]bool{"panel": true, "api": true}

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
	// The protection and the suspicious addresses and accounts are about
	// the server: the role admin sees them (SPEC §42.1).
	var guard core.Guard
	var suspects []core.Indicator
	if base.Admin() {
		if guard, err = h.core.AdminGuard(r.Context(), base.who); err == nil {
			suspects, err = h.core.AdminIndicators(r.Context(), base.who)
		}
		if err != nil {
			h.refused(w, r, err)
			return
		}
	}
	approvals, err := h.core.Approvals(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := locksPage{panelPage: base, ShowBlocks: true, ShowApprovals: guard.Approvals || len(approvals) != 0}
	cat := p.Catalog()
	for i := range approvals {
		a := &approvals[i]
		p.Approvals = append(p.Approvals, approvalView{ID: a.ID, Account: a.Account, App: a.Profile, Address: a.ClientIP,
			Until: a.Expires.Local().Format("15:04:05"), ISO: ui.ISO(a.Expires), Label: p.T("locks.approvals.cancel_label", "name", a.Account, "app", a.Profile)})
	}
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
		v := p.lock(l)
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
		reason, by := blockOrigin(cat, &b)
		v := blockView{Name: cmp.Or(b.Account, b.Key), Reason: reason, By: by, ISO: ui.ISO(b.Created), Since: cat.DayTime(b.Created, p.Now), Until: p.T("locks.blocks.forever")}
		// By the key: the DN may be that of another entry by now.
		if b.DN != "" {
			v.Href = cardHref(b.Key)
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
// address and the event types behind it; admin marks the events about the
// server, which the role admin alone sees (SPEC §42.1).
var eventGroups = []struct {
	value, key string
	types      []string
	admin      bool
}{
	{value: "", key: "events.show.all"},
	{value: showSignins, key: "events.show.signins"}, // a selection of the sign-in history (signins.go)
	{value: "blocks", key: "events.show.blocks", types: []string{"lock", "unlock", "local_block_set", "local_block_removed", "lockdown", "rate_limited", "tarpit", "approval_paused"}},
	{value: "attacks", key: "events.show.attacks", admin: true, types: []string{"attack_start", "attack_summary", "attack_end", "recon", "anomaly", "honeytoken"}},
	{value: "passwords", key: "events.show.passwords", types: []string{"password_set", "password_changed", "password_removed", "password_captured", "password_link_created", "password_link_used",
		"password_link_revoked", "totp_enrolled", "totp_reset", "totp_merged", "self_enrolled", "totp_self_enrolled", "console_password_set", "console_password_removed",
		"app_password_set", "app_password_revoked", "password_breached", "password_must_change", "breached_passwords_found"}},
	{value: "administrators", key: "events.show.admins", admin: true, types: []string{"admin_action", "server_request", "config_changed", "recipient_changed", "settings_changed", "dir_changed", "dir_import", "api_call", "api_denied", "sync_held", "sync_approved", "sync_rejected", "sync_expiry_warning", "account_held", "account_admitted"}},
	{value: "service", key: "events.show.service", admin: true, types: []string{"startup", "shutdown", "config_reload", "insecure_config", "upstream_down", "upstream_up", "upstream_service_bind_suspended",
		"stale_served", "replica_synced", "replica_sync_failed", "cert_expiring", "cert_renewed", "store_locked", "store_unlocked", "store_keys_migrated",
		"store_backup_done", "store_backup_failed", "store_backup_downloaded", "privacy_seal_failed", "privacy_log_mismatch", "log_mismatch", "log_records_lost", "log_unchecked", "ended_access_repeated", "ended_access_failed", "disk_low", "disk_ok", "breached_list_updated", "breached_list_failed", "breached_list_missing", "technical_login_failed", "recipient_blocked"}},
}

// eventRow is one row of the page of events.
type eventRow struct {
	eventView
	App string
	// Count describes joined events.
	Count string
	// PersonHref and AddressHref list the sign-ins of the person and of
	// the address of the row; the labels name them for a screen reader.
	PersonHref, PersonLabel   string
	AddressHref, AddressLabel string
	// RequireHref opens the card with «Require a change» after «This was
	// not me»: the password is probably known to somebody else.
	RequireHref, RequireLabel string
}

// eventsPage is the data of the page of events (SPEC §21.3, §38.5).
type eventsPage struct {
	*panelPage
	Filters []filterView
	Events  []eventRow
	Note    string
	// Buffer: the store does not hand events out, the list holds the
	// recent ones in memory.
	Buffer bool
	// Signin is the selection of the sign-in history; nil for another
	// filter.
	Signin *signinView
	// CodeError is a refused code of the export.
	CodeError string
}

func (h *Handler) events(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "events.title")
	if !ok {
		return
	}
	show := r.URL.Query().Get("show")
	p := h.eventsPageOf(base, show)
	if show == showSignins {
		h.signIns(w, r, p, r.URL.Query(), http.StatusOK)
		return
	}
	q := core.EventQuery{Limit: eventsShown}
	known := false
	for _, g := range eventGroups {
		if g.value == show && (!g.admin || base.Admin()) {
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
	p.Buffer = list.Source != core.SourceHistory
	for _, e := range slices.Backward(list.Records) {
		row := eventRow{eventView: eventOf(cat, e, p.Now), App: e.Profile, Count: signinCount(cat, e, p.Now)}
		rowLinks(base, &row, e)
		p.Events = append(p.Events, row)
	}
	if len(list.Records) >= eventsShown {
		p.Note = p.N("events.newest", eventsShown)
	}
	h.render.Render(w, http.StatusOK, "events", p)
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
	// Linked: the administrator has a link not used yet; CancelLabel
	// names the administrator for the button that cancels it.
	Linked      bool
	CancelLabel string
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
	// Key and Label are of the button of an account that waits for a
	// confirmation.
	Key, Label string
}

// adminsPage is the data of the page of administrators (SPEC §21.3,
// §32.3).
type adminsPage struct {
	*panelPage
	Roles []roleView
	// Waiting are the accounts whose loss of a role an administrator
	// confirms (SPEC §50.2, rule 8).
	Waiting []lostView
	Lost    []lostView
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
		v := lostOf(&p, l)
		if l.Waiting {
			v.Key, v.Label = l.Key, p.T("admins.wait.label", "name", l.Account)
			p.Waiting = append(p.Waiting, v)
			continue
		}
		p.Lost = append(p.Lost, v)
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
	if c := accessChip(cat, &core.User{Access: a.Access, Blocked: a.Blocked, Held: a.Held}, p.Now); c.Kind != "ok" {
		v.Access = &c
	}
	switch {
	case a.TOTPOrigin == originLink:
		v.App = p.T("users.app.connected")
	case a.TOTPOrigin == originUserLink, a.TOTPOrigin == originWindow:
		v.App = p.T("admins.app.user_link")
	case a.TOTP:
		v.App = p.T("admins.app.self")
	}
	linkText := ""
	if a.Link != nil {
		linkText = p.T("admins.app.link", "time", cat.ClockOrDay(a.Link.Expires, p.Now))
		v.Linked, v.CancelLabel = true, p.T("admins.link.cancel_label", "name", a.Account)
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
