package portal

// This file: the passwords of the applications of the person (SPEC
// §31.4): the list on the account screen, a new password, generated and
// shown once or chosen by the person, and its revocation. Each change is
// confirmed with the own password and, when 2FA is connected, a code; the
// core checks both behind the sign-in limits.

import (
	"errors"
	"net/http"
	"net/url"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// Addresses of the passwords of applications.
const (
	pathAppPasswordNew    = "/app-passwords/new"
	pathAppPasswordRevoke = "/app-passwords/revoke"
)

// maxProfile bounds the name of an application in an address or a form,
// as the core does.
const maxProfile = 128

// appView is one application with a password of its own.
type appView struct {
	Profile, Title string
	// State says whether the application has a password, when it was set
	// and last used; Note whether it takes the own password too.
	State, Note string
	// Href opens a new password; Action is its text and ActionLabel names
	// the application for screen readers.
	Href, Action, ActionLabel string
	// RevokeHref opens the revocation; empty without a password.
	RevokeHref, RevokeLabel string
	// Age marks a password whose age ends soon or has ended; Until says
	// until when a password is valid; Gone that the application no
	// longer accepts it.
	Age         ui.Chip
	Until, Gone string
	// Mark marks a password that must be changed or that was found in
	// the list of breached passwords, and Advice says what to do.
	Mark   ui.Chip
	Advice string
}

// appNewPage asks to confirm a generated password of an application.
type appNewPage struct {
	confirmPage
	App appView
	// Sign is what the browser signs the request with.
	Sign signing
	// Rotate reports that the new password replaces the current one.
	Rotate bool
}

// appOwnPage is the form of a password the person chooses for an
// application.
type appOwnPage struct {
	newPage
	App    appView
	Sign   signing
	Rotate bool
}

// appShownPage shows a generated password once.
type appShownPage struct {
	*page
	App      appView
	Password string
}

// appRevokePage asks to confirm the revocation of a password.
type appRevokePage struct {
	confirmPage
	App appView
	// What says what stops working and what the application still takes.
	What string
}

// appAction is the text of an action of an application and its label
// for screen readers.
type appAction struct{ text, label string }

// appActions are the actions of an application: by its mode, without and
// with a password.
var appActions = map[string][2]appAction{
	core.AppGenerated: {{"portal.apps.create", "portal.apps.create_label"}, {"portal.apps.renew", "portal.apps.renew_label"}},
	core.AppOwn:       {{"portal.apps.set", "portal.apps.set_label"}, {"portal.apps.change", "portal.apps.change_label"}},
}

// appView describes an application of the person for the pages.
func (p *page) appView(a *core.PortalAppPassword) appView {
	cat := p.Catalog()
	q := "?" + url.Values{"profile": {a.Profile}}.Encode()
	v := appView{Profile: a.Profile, Title: a.Title, Href: pathAppPasswordNew + q, State: p.T("portal.apps.none"),
		Note: p.appNote(a)}
	actions := appActions[core.AppGenerated]
	if a.Mode == core.AppOwn {
		actions = appActions[core.AppOwn]
	}
	action := actions[0]
	if a.Set != nil {
		action = actions[1]
		v.State = p.T("portal.apps.set_unused", "set", cat.Day(*a.Set, p.Now))
		if a.Last != nil {
			v.State = p.T("portal.apps.set_used", "set", cat.Day(*a.Set, p.Now), "last", cat.Day(*a.Last, p.Now))
		}
		v.RevokeHref = pathAppPasswordRevoke + q
		v.RevokeLabel = p.T("portal.apps.revoke_label", "name", a.Title)
		p.appAge(&v, a)
		p.appMarks(&v, a)
	}
	v.Action, v.ActionLabel = p.T(action.text), p.T(action.label, "name", a.Title)
	return v
}

// appNote says which other password the application takes from this person
// (SPEC §40.4). A core of an older version says only whether it takes none.
func (p *page) appNote(a *core.PortalAppPassword) string {
	switch {
	case a.Main == core.MainOwn, a.Main == "" && !a.Only:
		return p.T("portal.apps.also")
	case a.Main == core.MainDirectory && a.MainUntil != nil:
		return p.T("portal.apps.directory", "day", p.Catalog().Day(*a.MainUntil, p.Now))
	case a.Main == core.MainMissing:
		return p.T("portal.apps.missing")
	}
	return p.T("portal.apps.only")
}

// appRevoked says what the revocation of the password of the application
// changes for this person.
func (p *page) appRevoked(a *core.PortalAppPassword) string {
	switch {
	case a.Main == core.MainOwn, a.Main == "" && !a.Only:
		return p.T("portal.apps.revoke.also")
	case a.RevokedUntil != nil:
		return p.T("portal.apps.revoke.directory", "day", p.Catalog().Day(*a.RevokedUntil, p.Now))
	}
	return p.T("portal.apps.revoke.only")
}

// appAge describes the age of the password of an application (SPEC
// §31.9): until when it is valid, a mark while it ends soon and, once it
// has ended, that the application no longer accepts it.
func (p *page) appAge(v *appView, a *core.PortalAppPassword) {
	if a.PasswordExpires == nil {
		return
	}
	day := p.Catalog().Day(*a.PasswordExpires, p.Now)
	switch a.Age {
	case core.AgeExpiring:
		v.Age = ui.Chip{Kind: "warn", Icon: "clock", Text: p.T("portal.apps.age.expiring", "day", day)}
	case core.AgeOver:
		v.Age = ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("portal.apps.age.expired", "day", day)}
		v.Gone = p.T("portal.apps.age.gone")
	default:
		v.Until = p.T("portal.apps.age.until", "day", day)
	}
}

// appMarks describes a password of an application that must be changed
// or that was found in the list of breached passwords (SPEC §31.9). The
// application no longer accepts a password that must be changed: the
// advice says so in place of the end of the age.
func (p *page) appMarks(v *appView, a *core.PortalAppPassword) {
	switch {
	case a.Required != "":
		v.Mark = ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("portal.apps.mark.required")}
		v.Advice, v.Gone = p.T("portal.apps.mark.required_note"), ""
	case a.Breached:
		v.Mark = ui.Chip{Kind: "warn", Icon: "warning", Text: p.T("portal.apps.mark.breached")}
		v.Advice = p.T("portal.apps.mark.breached_note")
	}
}

// appOf returns the account and its application of profile; it answers
// 404 for a profile that is not one of the applications of the person.
func (h *Handler) appOf(w http.ResponseWriter, r *http.Request, who core.Caller, profile string) (core.PortalAccount, core.PortalAppPassword, bool) {
	acc, err := h.core.PortalAccount(r.Context(), who)
	if err != nil {
		h.refused(w, r, err)
		return acc, core.PortalAppPassword{}, false
	}
	if profile != "" && len(profile) <= maxProfile {
		for _, a := range acc.AppPasswords {
			if a.Profile == profile {
				return acc, a, true
			}
		}
	}
	h.Fail(w, r, http.StatusNotFound)
	return acc, core.PortalAppPassword{}, false
}

// appNewOf builds the page of a new generated password.
func (h *Handler) appNewOf(w http.ResponseWriter, r *http.Request, who core.Caller, acc *core.PortalAccount, a *core.PortalAppPassword) (appNewPage, bool) {
	cp, ok := h.startConfirm(w, r, who, acc, "portal.apps.new.title", pathAppPasswordNew+"?"+url.Values{"profile": {a.Profile}}.Encode())
	if !ok {
		return appNewPage{}, false
	}
	cp.setTitle(cp.T("portal.apps.new.title", "name", a.Title))
	sign, ok := h.signing(w, r, who, cp.page)
	return appNewPage{confirmPage: cp, App: cp.appView(a), Rotate: a.Set != nil, Sign: sign}, ok
}

// appOwnOf builds the form of a password the person chooses.
func (h *Handler) appOwnOf(w http.ResponseWriter, r *http.Request, who core.Caller, acc *core.PortalAccount, a *core.PortalAppPassword) (appOwnPage, bool) {
	base := h.start(w, r, "portal.apps.own.title")
	if !base.ready {
		h.Fail(w, r, http.StatusServiceUnavailable)
		return appOwnPage{}, false
	}
	base.CSRF = who.CSRF
	p := h.buildNew(base, pathAppPasswordNew, acc.Account, "", acc.Words)
	p.setTitle(p.T("portal.apps.own.title", "name", a.Title))
	p.Back, p.TOTP, p.view = pathAppPasswordNew+"?"+url.Values{"profile": {a.Profile}}.Encode(), acc.TOTP, "app_own"
	differs := "portal.apps.own.differs"
	if acc.DirectoryPassword {
		differs = "portal.new.note.work"
	}
	p.Notes = append(p.Notes, p.T(differs))
	sign, ok := h.signing(w, r, who, p.page)
	return appOwnPage{newPage: p, App: p.appView(a), Rotate: a.Set != nil, Sign: sign}, ok
}

// appPasswordPage is the page of a new password of an application: the
// confirmation of a generated one or the form of an own one.
func (h *Handler) appPasswordPage(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	acc, a, ok := h.appOf(w, r, who, r.URL.Query().Get("profile"))
	if !ok {
		return
	}
	if a.Mode == core.AppOwn {
		if p, ok := h.appOwnOf(w, r, who, &acc, &a); ok {
			h.render.Render(w, p.Sign.status(), "app_own", p)
		}
		return
	}
	if p, ok := h.appNewOf(w, r, who, &acc, &a); ok {
		h.render.Render(w, p.Sign.status(), "app_new", p)
	}
}

// appPassword makes a new password of an application. A generated
// password is in this answer only: no address shows it again.
func (h *Handler) appPassword(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	acc, a, ok := h.appOf(w, r, who, r.PostForm.Get("profile"))
	if !ok {
		return
	}
	if a.Mode == core.AppOwn {
		h.appOwn(w, r, who, &acc, &a)
		return
	}
	p, ok := h.appNewOf(w, r, who, &acc, &a)
	if !ok {
		return
	}
	if p.Sign.Trouble != "" {
		h.render.Render(w, p.Sign.status(), "app_new", p)
		return
	}
	current, otp, ok := p.typedConfirm(r)
	if !ok {
		h.render.Render(w, http.StatusUnauthorized, "app_new", p)
		return
	}
	password, err := h.core.PortalAppGenerate(r.Context(), who, a.Profile, current, otp, signed(r))
	switch {
	case err == nil:
		shown := appShownPage{page: p.page, App: p.App, Password: password}
		shown.setTitle(shown.T("portal.apps.shown.title", "name", a.Title))
		h.render.Render(w, http.StatusOK, "app_shown", shown)
	case credentials(err):
		p.refuseConfirm()
		h.render.Render(w, http.StatusUnauthorized, "app_new", p)
	case p.refusedSign(&p.Sign, err):
		h.render.Render(w, http.StatusForbidden, "app_new", p)
	default:
		h.refused(w, r, err)
	}
}

// appOwn keeps the password the person chose. A wrong current password
// and a wrong code read the same; the core looks at the new password only
// when both are right.
func (h *Handler) appOwn(w http.ResponseWriter, r *http.Request, who core.Caller, acc *core.PortalAccount, a *core.PortalAppPassword) {
	p, ok := h.appOwnOf(w, r, who, acc, a)
	if !ok {
		return
	}
	if p.Sign.Trouble != "" {
		h.render.Render(w, p.Sign.status(), "app_own", p)
		return
	}
	password, ok := p.typed(r)
	if !ok {
		h.render.Render(w, http.StatusUnprocessableEntity, "app_own", p)
		return
	}
	current, otp := r.PostForm.Get("current"), otpField(r)
	cp := confirmPage{page: p.page, TOTP: p.TOTP}
	if current == "" || len(current) > maxPassword || (p.TOTP && otp == "") {
		cp.refuseConfirm()
		h.render.Render(w, http.StatusUnauthorized, "app_own", p)
		return
	}
	err := h.core.PortalAppSet(r.Context(), who, a.Profile, current, otp, password, signed(r))
	switch {
	case err == nil:
		web.Redirect(w, pathHome+"?notice=app_password_set")
	case errors.Is(err, core.ErrPolicy):
		p.refusedBy(err)
		h.render.Render(w, http.StatusUnprocessableEntity, "app_own", p)
	case credentials(err):
		cp.refuseConfirm()
		h.render.Render(w, http.StatusUnauthorized, "app_own", p)
	case p.refusedSign(&p.Sign, err):
		h.render.Render(w, http.StatusForbidden, "app_own", p)
	default:
		h.refused(w, r, err)
	}
}

// appRevokeOf builds the confirmation of a revocation; it answers 404 for
// an application without a password.
func (h *Handler) appRevokeOf(w http.ResponseWriter, r *http.Request, who core.Caller, profile string) (appRevokePage, bool) {
	acc, a, ok := h.appOf(w, r, who, profile)
	if !ok {
		return appRevokePage{}, false
	}
	if a.Set == nil {
		h.Fail(w, r, http.StatusNotFound)
		return appRevokePage{}, false
	}
	cp, ok := h.startConfirm(w, r, who, &acc, "portal.apps.revoke.title", pathAppPasswordRevoke+"?"+url.Values{"profile": {a.Profile}}.Encode())
	if !ok {
		return appRevokePage{}, false
	}
	cp.setTitle(cp.T("portal.apps.revoke.title", "name", a.Title))
	return appRevokePage{confirmPage: cp, App: cp.appView(&a), What: cp.appRevoked(&a)}, true
}

// appRevokePage asks to confirm the revocation of a password.
func (h *Handler) appRevokePage(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	if p, ok := h.appRevokeOf(w, r, who, r.URL.Query().Get("profile")); ok {
		h.render.Render(w, http.StatusOK, "app_revoke", p)
	}
}

// appRevoke revokes a password once the own password and the code
// confirm it.
func (h *Handler) appRevoke(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	p, ok := h.appRevokeOf(w, r, who, r.PostForm.Get("profile"))
	if !ok {
		return
	}
	current, otp, ok := p.typedConfirm(r)
	if !ok {
		h.render.Render(w, http.StatusUnauthorized, "app_revoke", p)
		return
	}
	err := h.core.PortalAppRevoke(r.Context(), who, p.App.Profile, current, otp)
	switch {
	case err == nil:
		web.Redirect(w, pathHome+"?notice=app_password_revoked")
	case credentials(err):
		p.refuseConfirm()
		h.render.Render(w, http.StatusUnauthorized, "app_revoke", p)
	default:
		h.refused(w, r, err)
	}
}
