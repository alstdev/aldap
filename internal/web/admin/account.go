package admin

import (
	"errors"
	"net/http"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// pathAccount is the page of the own console sign-in (SPEC §32.2).
const (
	pathAccount         = "/account"
	pathAccountPassword = "/account/password"
	pathAccountSessions = "/account/sessions/end"
)

// maxSession bounds the name of a session in a form.
const maxSession = 64

// accountPage is the data of the page of the own console sign-in: the
// console password, changed with the current one and a 2FA code, the
// authenticator app and the open sessions. The password and the app of
// the emergency administrator are in the configuration file: its page has
// the sessions only.
type accountPage struct {
	*panelPage
	// Password: the console asks for a console password (vault and
	// standalone).
	Password bool
	// Changed says when the console password was set; "" without one.
	Changed string
	// MinLength is the least length of a console password.
	MinLength int
	// Linked: the app is connected with a link from an administrator.
	Linked bool
	// Field marks the field the error is about.
	Field string
	// Directory: the account signed in from the directory.
	Directory bool
	// Sessions are the open sessions of the console; Others: there is one
	// besides that of this browser (SPEC §42.14).
	Sessions []ui.SessionView
	Others   bool
}

func (h *Handler) account(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "account.title")
	if !ok {
		return
	}
	h.accountPage(w, r, base, "", http.StatusOK, nil)
}

// accountPage writes the page with an error about one field; rules are
// the rules of the policy a new password broke.
func (h *Handler) accountPage(w http.ResponseWriter, r *http.Request, base *panelPage, field string, status int, refusal *core.Error) {
	acct, err := h.core.AdminConsoleAccount(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := accountPage{panelPage: base, Password: acct.PasswordApplies, MinLength: acct.MinLength, Linked: acct.TOTPOrigin == originLink, Field: field,
		Directory: base.sess.Kind == core.KindDirectory}
	p.Sessions, p.Others = p.Page.Sessions(acct.Sessions)
	if refusal != nil {
		p.Error = policyText(p.Page, p.MinLength, refusal)
	}
	if acct.PasswordSet != nil {
		p.Changed = p.T("account.password.changed", "ago", p.Catalog().Ago(p.Now.Sub(*acct.PasswordSet)))
	}
	h.render.Render(w, status, "account", p)
}

// accountPassword changes the console password of the caller.
func (h *Handler) accountPassword(w http.ResponseWriter, r *http.Request) {
	base, ok := h.action(w, r, "account.title")
	if !ok {
		return
	}
	if base.sess.Kind != core.KindDirectory {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	current, code := r.PostForm.Get("current"), field(r, "otp")
	password, repeat := r.PostForm.Get("password"), r.PostForm.Get("repeat")
	again := func(text, field string, status int) {
		base.Error = text
		h.accountPage(w, r, base, field, status, nil)
	}
	switch {
	case current == "":
		again(base.T("account.error.current"), "current", http.StatusBadRequest)
		return
	case password == "" || repeat == "":
		again(base.T("connect.password.error.empty"), "password", http.StatusBadRequest)
		return
	case password != repeat:
		again(base.T("connect.password.error.mismatch"), "repeat", http.StatusBadRequest)
		return
	case len(current) > maxPassword || len(password) > maxPassword:
		again(base.T("connect.password.error.rules"), "password", http.StatusBadRequest)
		return
	}
	err := h.core.AdminConsolePassword(r.Context(), base.who, current, code, password)
	var ce *core.Error
	switch {
	case err == nil:
		// The core ends every session of the account, this one too.
		h.cookies.ClearSession(w)
		web.Redirect(w, pathSignIn+"?notice=console-password")
	case errors.Is(err, core.ErrCredentials):
		again(base.T("account.error.wrong"), "current", http.StatusForbidden)
	case errors.Is(err, core.ErrPolicy) && errors.As(err, &ce):
		h.accountPage(w, r, base, "password", http.StatusBadRequest, ce)
	default:
		h.refused(w, r, err)
	}
}

// accountSessions ends another session of the caller, or all of them when
// the form names none. A session that has ended already, an unknown name
// and that of somebody else's session get the same answer.
func (h *Handler) accountSessions(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "account.title")
	if !ok {
		return
	}
	id, notice := r.PostForm.Get("session"), "session-ended"
	id = id[:min(len(id), maxSession)]
	if id == "" {
		notice = "sessions-ended"
	}
	end := func() error { return h.core.AdminSessionsEnd(r.Context(), p.who, id) }
	if _, asked := r.PostForm["otp"]; asked && end() == nil {
		// The form with the code came twice: the first one used the code
		// up, and the check it made is still fresh.
		web.Redirect(w, withNotice(pathAccount, notice))
		return
	}
	switch h.run(w, r, p, pathAccount, end) {
	case done:
		web.Redirect(w, withNotice(pathAccount, notice))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}
