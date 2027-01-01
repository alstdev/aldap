package admin

import (
	"net/http"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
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
	// Marks mark a console password that must be changed and one found
	// in the list of breached passwords; RequireHref opens the
	// confirmation of «Require a change», empty when the card offers
	// none (the role admin only, SPEC §31.9). MarkNote says what the
	// marks mean.
	Marks       []ui.Chip
	MarkNote    string
	RequireHref string
}

// Origins of a 2FA secret.
const (
	originLink = "link"
	originSelf = "self"
	// originUserLink is a link for connecting 2FA to an account without a
	// role in the console.
	originUserLink = "user_link"
	// originWindow: the person connected it after a sign-in with the work
	// password alone.
	originWindow = "window"
)

// originTexts are the texts about how the authenticator app of an
// account with a role was connected.
var originTexts = map[string]string{
	originLink:     "account.app.linked",
	originSelf:     "console.app.self",
	originUserLink: "console.app.user_link",
	originWindow:   "console.app.window",
}

// console fills the console sign-in of an account with a role. Without
// the list of administrators the card is shown without it.
func (h *Handler) console(r *http.Request, p *userPage, card *core.UserCard) {
	if card.PanelRole == "" {
		return
	}
	list, err := h.core.AdminAdmins(r.Context(), p.who)
	if err != nil {
		h.log.Warn("admin panel sign-in of the card not read", "err", err)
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
	if text := originTexts[a.TOTPOrigin]; text != "" {
		v.App = p.T(text)
	}
	if a.Link != nil {
		v.Link = p.T("admins.app.link", "time", cat.ClockOrDay(a.Link.Expires, p.Now))
	}
	if m := card.ConsolePassword; m != nil && a.ConsolePasswordApplies {
		v.Marks = markChips(p.panelPage, *m, false)
		switch {
		case m.Required != "":
			v.MarkNote = p.T("console.password.required_note")
		case m.Breached:
			v.MarkNote = p.T("console.password.breached_note")
		}
		if p.Vault() && p.Admin() && !p.Left && m.Required == "" {
			v.RequireHref = requireHref(p.Href, core.AgeKindConsole, "")
		}
	}
	p.Console = v
}
