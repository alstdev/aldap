package admin

import (
	"net/http"

	"aldap/internal/web/core"
)

// consoleView is the console sign-in of an account with a role, on its
// card (SPEC §32.1, §32.2).
type consoleView struct {
	// Account is the name the console link is created for.
	Account string
	// Password says whether and when the console password was set; ""
	// when the console asks for none (proxy).
	Password string
	App      string
	// Link says until when the created console link works; "" without
	// one.
	Link string
	// CanLink: the role admin creates console links.
	CanLink bool
}

// Origins of a 2FA secret.
const (
	originLink = "link"
	originSelf = "self"
)

// console fills the console sign-in of an account with a role. Without
// the list of administrators the card is shown without it.
func (h *Handler) console(r *http.Request, p *userPage, card *core.UserCard) {
	if card.PanelRole == "" {
		return
	}
	list, err := h.core.AdminAdmins(r.Context(), p.who)
	if err != nil {
		h.log.Warn("console sign-in of the card not read", "err", err)
		return
	}
	var a *core.Admin
	for i := range list {
		if list[i].Key == card.Key {
			a = &list[i]
			break
		}
	}
	if a == nil {
		return
	}
	cat := p.Catalog()
	v := &consoleView{Account: a.Account, App: p.T("user.app.none"), CanLink: p.Admin()}
	if a.ConsolePasswordApplies {
		v.Password = p.T("console.password.none")
		if a.ConsolePassword != nil {
			v.Password = p.T("console.password.set", "ago", cat.Ago(p.Now.Sub(*a.ConsolePassword)))
		}
	}
	switch a.TOTPOrigin {
	case originLink:
		v.App = p.T("account.app.linked")
	case originSelf:
		v.App = p.T("console.app.self")
	}
	if a.Link != nil {
		v.Link = p.T("admins.app.link", "time", cat.ClockOrDay(a.Link.Expires, p.Now))
	}
	p.Console = v
}
