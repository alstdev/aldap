package admin

// This file: the marks of the passwords of an account on its card and
// «Require a change» (SPEC §31.9): a password found in the list of
// breached passwords, a password that must be changed before its next
// use, and the action that asks for a new one.

import (
	"net/http"
	"net/url"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// pathRequireChange asks for a new password of an account.
const pathRequireChange = "/users/require-change"

// openRequire shows the confirmation of «Require a change» open on the
// card: of the password of cardState.RequireKind (and cardState.Profile).
const openRequire = "require"

// requireKinds are the kinds of password a change is required of.
var requireKinds = map[string]bool{core.AgeKindMain: true, core.AgeKindConsole: true, core.AgeKindApp: true}

// requireHref is the address of the card with the confirmation of a
// change of the password of kind (and of the application of profile).
func requireHref(card, kind, profile string) string {
	v := url.Values{"open": {openRequire}, "kind": {kind}}
	if profile != "" {
		v.Set("profile", profile)
	}
	return card + "&" + v.Encode()
}

// requireForm is the confirmation of «Require a change» of one password.
type requireForm struct {
	// CSRF and DN are the token of the session and the account the form
	// names; Kind and Profile the password.
	CSRF, DN, Kind, Profile string
	// Confirm asks the question, Warning says what follows; Back closes
	// the confirmation.
	Confirm, Warning string
	Submit, Cancel   string
	Back             string
}

// markChips are the chips of the marks of a password: one that must be
// changed (applications no longer accept it), or one the own policy asks
// to change (mustNote: applications accept it until then), and one found
// in the list of breached passwords.
func markChips(p *panelPage, m core.PasswordMarks, mustNote bool) []ui.Chip {
	var out []ui.Chip
	switch {
	case m.Required != "":
		out = append(out, ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("user.password.must_change")})
	case mustNote:
		out = append(out, ui.Chip{Kind: "warn", Icon: "warning", Text: p.T("user.password.must_change")})
	}
	if m.Breached {
		out = append(out, ui.Chip{Kind: "warn", Icon: "warning", Text: p.T("user.password.breached")})
	}
	return out
}

// markNote says what the marks of the own password mean; "" without
// one.
func markNote(cat *ui.Catalog, m core.PasswordMarks) string {
	switch {
	case m.Required == core.CauseAdmin:
		return cat.T("user.password.required_admin")
	case m.Required == core.CauseBreached:
		return cat.T("user.password.required_breached")
	case m.Required == core.CauseSeparator:
		return cat.T("user.password.required_separator")
	case m.Breached:
		return cat.T("user.password.breached_note")
	}
	return ""
}

// mayRequire reports a card whose passwords the role of the session may
// require a change of: own passwords, the role operator or admin, and
// for an account with a role in the console the role admin only.
func (p *userPage) mayRequire() bool {
	return p.Vault() && p.Operator() && !p.LinkAdminOnly && !p.Left
}

// ownPassword fills the marks of the own password and the offer of
// «Require a change», which a password that must be changed already
// lacks.
func (p *userPage) ownPassword(card *core.UserCard) {
	if !card.OwnPassword {
		return
	}
	var marks core.PasswordMarks
	must := false
	if pw := card.Password; pw != nil {
		marks, must = pw.PasswordMarks, pw.MustChange
	}
	p.PasswordMarks = markChips(p.panelPage, marks, must)
	if p.mayRequire() && marks.Required == "" {
		p.RequireMain = requireHref(p.Href, core.AgeKindMain, "")
	}
	p.RemovePassword = card.PasswordRemovable && p.Admin()
}

// requireConfirm fills the confirmation of «Require a change» the
// address opens. A confirmation of a password the card offers no change
// of (gone, already to be changed, or not for the role) is not shown.
func (p *userPage) requireConfirm() {
	if p.Open != openRequire {
		return
	}
	f := &requireForm{CSRF: p.CSRF, DN: p.DN, Kind: p.RequireKind, Back: p.Href,
		Submit: p.T("user.require.submit"), Cancel: p.T("action.cancel")}
	ok := false
	switch p.RequireKind {
	case core.AgeKindMain:
		ok = p.RequireMain != ""
		f.Confirm, f.Warning = p.T("user.require.confirm_main"), p.T("user.require.warning_main")
	case core.AgeKindConsole:
		ok = p.Console != nil && p.Console.RequireHref != ""
		f.Confirm, f.Warning = p.T("user.require.confirm_console"), p.T("user.require.warning_console")
	case core.AgeKindApp:
		for _, a := range p.AppPasswords {
			if a.Profile == p.Profile && a.RequireHref != "" {
				ok = true
				f.Profile, f.Confirm = a.Profile, p.T("user.require.confirm_app", "name", a.Title)
			}
		}
		f.Warning = p.T("user.require.warning_app")
	}
	if !ok {
		p.Open, p.Profile, p.RequireKind = "", "", ""
		return
	}
	p.RequireForm = f
}

// requireChange asks for a new password of the kind of the form (field
// kind: main, console or app with the field profile) before its next
// use. A form whose kind and application do not go together is refused.
func (h *Handler) requireChange(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "users.title")
	if !ok {
		return
	}
	account, ok := accountField(r)
	kind, profile := r.PostForm.Get("kind"), r.PostForm.Get("profile")
	if !ok || !requireKinds[kind] || (kind == core.AgeKindApp) != (profile != "") || len(profile) > maxProfileLen {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	// Without own passwords the action does not exist (SPEC §21.3).
	if !p.Vault() {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	back := cardHref(account)
	switch h.run(w, r, p, back, func() error { return h.core.AdminRequireChange(r.Context(), p.who, account, kind, profile) }) {
	case done:
		web.Redirect(w, withNotice(back, "change-required"))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}
