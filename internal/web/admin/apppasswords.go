package admin

// This file: the passwords of the applications of an account on its card
// (SPEC §31.5): which applications have one, how it was set, when it was
// set and last used, and their revocation.

import (
	"net/http"
	"net/url"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// pathAppPasswordRevoke revokes the password of one application of an
// account, or every one.
const pathAppPasswordRevoke = "/users/app-passwords/revoke" //nolint:gosec // G101: a route, not a credential

// openAppPasswords shows the confirmation of a revocation open on the
// card: of the application cardState.Profile, or of every one.
const openAppPasswords = "app-passwords"

// maxProfileLen bounds the name of an application in an address or a
// form, as the core does.
const maxProfileLen = 128

// appKindKeys are the texts of how a password of an application was set.
var appKindKeys = map[string]string{"generated": "user.app_passwords.generated", "own": "user.app_passwords.own"}

// userAppPasswordView is one password of an application on the card.
type userAppPasswordView struct {
	Profile, Title, Kind string
	Set, SetISO          string
	// Last is the last sign-in with the password, or the text that there
	// was none; LastISO is empty then.
	Last, LastISO string
	// Unused marks a password the application no longer takes; Marks a
	// password that must be changed and one found in the list of
	// breached passwords.
	Unused *ui.Chip
	Marks  []ui.Chip
	// RevokeHref opens the confirmation of its revocation; RevokeLabel
	// names the application for screen readers. RequireHref opens the
	// confirmation of «Require a change»; empty when the card offers none.
	RevokeHref, RevokeLabel   string
	RequireHref, RequireLabel string
}

// appPasswords fills the passwords of the applications of the card and
// keeps the confirmation open only for a password the account has.
func (p *userPage) appPasswords(list []core.UserAppPassword) {
	cat := p.Catalog()
	found := false
	for _, a := range list {
		v := userAppPasswordView{Profile: a.Profile, Title: a.Title, Kind: a.Kind,
			Set: cat.Day(a.Set, p.Now), SetISO: ui.ISO(a.Set), Last: p.T("user.app_passwords.never"),
			RevokeHref:  p.Href + "&" + url.Values{"open": {openAppPasswords}, "profile": {a.Profile}}.Encode(),
			RevokeLabel: p.T("user.app_passwords.revoke_label", "name", a.Title)}
		if key, ok := appKindKeys[a.Kind]; ok {
			v.Kind = p.T(key)
		}
		if a.Last != nil {
			v.Last, v.LastISO = cat.Day(*a.Last, p.Now), ui.ISO(*a.Last)
		}
		if a.Unused {
			v.Unused = &ui.Chip{Text: p.T("user.app_passwords.unused")}
			p.AppUnused = true
		}
		v.Marks = markChips(p.panelPage, a.PasswordMarks, false)
		p.AppRequired = p.AppRequired || a.Required != ""
		p.AppBreached = p.AppBreached || (a.Breached && a.Required == "")
		if p.mayRequire() && a.Required == "" && !a.Unused {
			v.RequireHref = requireHref(p.Href, core.AgeKindApp, a.Profile)
			v.RequireLabel = p.T("user.require.label", "name", a.Title)
		}
		if a.Profile == p.Profile {
			found, p.RevokeTitle = true, a.Title
		}
		p.AppPasswords = append(p.AppPasswords, v)
	}
	if p.Open != openAppPasswords {
		return
	}
	// A confirmation of a password that is gone, of every password of an
	// account with one at most, or for a role that may not revoke is not
	// shown.
	if !p.Operator() || (p.Profile != "" && !found) || (p.Profile == "" && len(list) < 2) {
		p.Open, p.Profile = "", ""
	}
}

// cardProfile reads the application the confirmation of an address
// revokes the password of, or the kind of the password and the
// application whose change it requires; false for an address the card
// never links.
func cardProfile(in url.Values, open string) (profile, kind string, ok bool) {
	profile, kind = in.Get("profile"), in.Get("kind")
	switch open {
	case openAppPasswords:
		return profile, kind, kind == "" && len(profile) <= maxProfileLen
	case openRequire:
		return profile, kind, requireKinds[kind] && (kind == core.AgeKindApp) == (profile != "") && len(profile) <= maxProfileLen
	}
	return profile, kind, profile == "" && kind == ""
}

// appPasswordRevoke revokes the password of the application of the form
// (field profile), or every password of the account (field all = "1");
// a form with both or neither is refused, so that a lost field never
// revokes every password.
func (h *Handler) appPasswordRevoke(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "users.title")
	if !ok {
		return
	}
	account, ok := accountField(r)
	profile, all := r.PostForm.Get("profile"), r.PostForm.Get("all") == "1"
	if !ok || (profile != "") == all || len(profile) > maxProfileLen {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if !p.Vault() {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	back, notice := cardHref(account), "app-password-revoked"
	if all {
		notice = "app-passwords-revoked"
	}
	switch h.run(w, r, p, back, func() error { return h.core.AdminAppPasswordRevoke(r.Context(), p.who, account, profile) }) {
	case done:
		web.Redirect(w, withNotice(back, notice))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}
