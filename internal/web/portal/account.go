package portal

import (
	"net/http"
	"strings"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// accountPage is the data of the account screen (SPEC §22.1).
type accountPage struct {
	*page
	Account string
	Access  ui.Chip
	// Until says when the account expires; empty when it does not.
	Until string
	// Locks say where sign-in is locked and until when (SPEC §38.3).
	Locks []string
	// Inactive are the locks for inactivity of the account and of its
	// applications and those that come; InactiveSoon is the banner of a
	// coming one (SPEC §34.3).
	Inactive     []inactiveLine
	InactiveSoon string
	// Password says when the own password was set; PasswordUntil until
	// when it is valid, empty without a limit; Expiring warns that its
	// age ends soon.
	Password      string
	PasswordUntil string
	Expiring      string
	// Breached warns that the own password was found in the list of
	// breached passwords; it takes the place of Expiring.
	Breached string
	// DirectoryPassword: the person signed in with the password of the
	// directory; there is no own password to show or change.
	DirectoryPassword bool
	// CreatePassword: the page offers to create an own password.
	CreatePassword bool
	// App reports a connected authenticator application. Console marks
	// an account with a role in the admin console: its app is connected
	// only with a link (SPEC §32.1). Merged shows the notice that the 2FA
	// codes became one.
	App     ui.Chip
	Console bool
	Merged  bool
	// Name is the display name of an entry of the own directory.
	Name string
	// ShowKeys reports that the person changes the own SSH keys; Keys
	// lists them.
	ShowKeys bool
	Keys     []keyView
	// Apps are the applications with a password of their own.
	Apps []appView
	// Details are the values of the fields the person changes.
	Details []detailView
	// Approvals tells how many requests to confirm a sign-in wait; empty
	// where no application asks for it. Waiting: at least one does.
	Approvals string
	Waiting   bool
	// Ahead names the applications the person opens sign-in to beforehand.
	Ahead string
	// Sessions are the open sessions of the page; Others: there is one
	// besides that of this browser (SPEC §42.14).
	Sessions []ui.SessionView
	Others   bool
	// Systems are the systems that show the person the requests.
	Systems []systemView
	// Privacy holds the data requests and the changes of the data; nil
	// without the personal data section.
	Privacy *privacyView
}

// accountNotices are the texts of the actions that lead to the account
// screen.
var accountNotices = map[string]string{
	"key_added": "portal.keys.new.added", "key_removed": "portal.keys.remove.removed", "details": "portal.details.saved",
	"access_restored": "portal.inactive.restored", "system_removed": "portal.systems.removed",
	noticeSessionEnded: "sessions.ended", noticeSessionsEnded: "sessions.others_ended", noticeSessionGone: "sessions.gone",
}

// ownNotices are the ones only a person of the own directory gets.
var ownNotices = map[string]bool{"portal.keys.new.added": true, "portal.keys.remove.removed": true, "portal.details.saved": true}

// appNotices are the texts of the changes of the passwords of
// applications.
var appNotices = map[string]string{ //nolint:gosec // G101: keys of notices, not credentials
	"app_password_set": "portal.apps.saved", "app_password_revoked": "portal.apps.revoked",
}

// account is the page after sign-in.
func (h *Handler) account(w http.ResponseWriter, r *http.Request) {
	who, sess, ok := h.session(w, r, "")
	if !ok {
		return
	}
	acc, err := h.core.PortalAccount(r.Context(), who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := accountPage{page: h.start(w, r, "portal.account.title"), Account: acc.Account, Console: acc.Console, Merged: acc.Merged,
		DirectoryPassword: acc.DirectoryPassword, CreatePassword: acc.CreatePassword}
	p.CSRF, p.Trusted = who.CSRF, sess.Trusted
	// The session exists only while the account has access: the core
	// checks it on every call and ends the session otherwise.
	p.Access = ui.Chip{Kind: "ok", Text: p.T("portal.account.access.active")}
	cat := p.Catalog()
	if acc.Expires != nil {
		p.Until = p.T("portal.account.access.until", "day", cat.Day(*acc.Expires, p.Now))
	}
	for _, l := range acc.Locks {
		p.Locks = append(p.Locks, lockText(p.page, l))
	}
	p.inactivity(&acc)
	if acc.PasswordSet != nil {
		p.Password = p.T("portal.account.password.changed", "ago", cat.Ago(p.Now.Sub(*acc.PasswordSet)))
	}
	if acc.PasswordExpires != nil {
		day := cat.Day(*acc.PasswordExpires, p.Now)
		p.PasswordUntil = p.T("portal.account.password.until", "day", day)
		if acc.PasswordAge == core.AgeExpiring {
			p.Expiring = p.T("portal.account.password.expiring", "day", day)
		}
	}
	if acc.PasswordBreached {
		p.Breached = p.T("portal.account.password.breached")
	}
	if acc.TOTP {
		p.App = ui.Chip{Kind: "ok", Text: p.T("portal.account.app.on")}
		if r.URL.Query().Get("notice") == "connected" {
			p.Notice = p.T("portal.account.app.connected")
		}
	}
	if d := acc.Directory; d != nil {
		p.own(d)
	}
	if key, ok := accountNotices[r.URL.Query().Get("notice")]; ok && (acc.Directory != nil || !ownNotices[key]) {
		p.Notice = p.T(key)
	}
	for i := range acc.AppPasswords {
		p.Apps = append(p.Apps, p.appView(&acc.AppPasswords[i]))
	}
	if key, ok := appNotices[r.URL.Query().Get("notice")]; ok {
		p.Notice = p.T(key)
	}
	if acc.Privacy != nil {
		p.privacy(acc.Privacy)
	}
	p.approvals(&acc)
	p.systems(&acc)
	p.Sessions, p.Others = p.page.Sessions(acc.Sessions)
	h.render.Render(w, http.StatusOK, "account", p)
}

// approvals tells how many sign-ins wait for the person and which
// applications the person opens sign-in to (SPEC §36.3, §36.5).
func (p *accountPage) approvals(acc *core.PortalAccount) {
	if len(acc.ApprovalsAhead) > 0 {
		p.Ahead = p.T("portal.approvals.home.ahead", "apps", strings.Join(acc.ApprovalsAhead, ", "))
	}
	if n := acc.Approvals; n != nil {
		p.Approvals, p.Waiting = p.T("portal.approvals.home.none"), *n > 0
		if p.Waiting {
			p.Approvals = p.N("portal.approvals.count", *n)
		}
	}
}

// own shows the own entry of the own directory: the name, the SSH keys
// when the person changes them and the details the person changes.
func (p *accountPage) own(d *core.PortalDirectory) {
	p.Name, p.ShowKeys = d.Name, d.Keys
	if d.Keys {
		for _, k := range d.SSHKeys {
			p.Keys = append(p.Keys, p.keyView(k))
		}
	}
	for i := range d.Fields {
		f := &d.Fields[i]
		p.Details = append(p.Details, detailView{Label: fieldLabel(p.Lang, f), Value: p.detailValue(f)})
	}
}

// closeMerged closes the notice that the 2FA codes became one; it is not
// shown again.
func (h *Handler) closeMerged(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	if err := h.core.PortalCloseMerged(r.Context(), who); err != nil {
		h.refused(w, r, err)
		return
	}
	web.Redirect(w, pathHome)
}

// lockText says where a lock applies and until when; nothing about the
// attempts or their addresses.
func lockText(p *page, l core.PortalLock) string {
	until := p.Catalog().DayTime(l.Until, p.Now)
	switch l.Scope {
	case core.ScopeApp:
		return p.T("portal.account.lock.app", "name", l.Title, "until", until)
	case core.ScopeDirectory:
		return p.T("portal.account.lock.directory", "until", until)
	}
	return p.T("portal.account.lock.all", "until", until)
}
