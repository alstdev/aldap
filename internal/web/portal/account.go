package portal

import (
	"net/http"

	"aldap/internal/web/ui"
)

// accountPage is the data of the account screen (SPEC §22.1).
type accountPage struct {
	*page
	Account string
	Access  ui.Chip
	// Until says when the account expires; empty when it does not.
	Until string
	// Password says when the own password was set.
	Password string
	// App reports a connected authenticator application.
	App ui.Chip
}

// account is the page after sign-in.
func (h *Handler) account(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	acc, err := h.core.PortalAccount(r.Context(), who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := accountPage{page: h.start(w, r, "portal.account.title"), Account: acc.Account}
	p.CSRF = who.CSRF
	// The session exists only while the account has access: the core
	// checks it on every call and ends the session otherwise.
	p.Access = ui.Chip{Kind: "ok", Text: p.T("portal.account.access.active")}
	cat := p.Catalog()
	if acc.Expires != nil {
		p.Until = p.T("portal.account.access.until", "day", cat.Day(*acc.Expires, p.Now))
	}
	if acc.PasswordSet != nil {
		p.Password = p.T("portal.account.password.changed", "ago", cat.Ago(p.Now.Sub(*acc.PasswordSet)))
	}
	if acc.TOTP {
		p.App = ui.Chip{Kind: "ok", Text: p.T("portal.account.app.on")}
		if r.URL.Query().Get("notice") == "connected" {
			p.Notice = p.T("portal.account.app.connected")
		}
	}
	h.render.Render(w, http.StatusOK, "account", p)
}
