package portal

// This file: the lock for inactivity on the user page (SPEC §34.3,
// §34.4): when access to the account or to an application is taken away
// or will be, and giving the access to an application back with a 2FA
// code where the application allows it.

import (
	"errors"
	"net/http"
	"net/url"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// pathRestore gives the access to an application back.
const pathRestore = "/restore"

// inactiveLine is one lock for inactivity on the account screen.
type inactiveLine struct {
	Text string
	// Restore leads to giving the access back; Label names the link for a
	// screen reader. Advice says what to do otherwise.
	Restore string
	Label   string
	Advice  string
}

// inactivity fills the lines of the lock for inactivity and the banner of
// a coming one.
func (p *accountPage) inactivity(acc *core.PortalAccount) {
	cat := p.Catalog()
	for _, in := range acc.Inactivity {
		day := cat.Day(in.Date, p.Now)
		var v inactiveLine
		switch {
		case in.Profile == "" && in.Locked:
			v.Text = p.T("portal.inactive.account_locked", "day", day)
		case in.Profile == "":
			v.Text = p.T("portal.inactive.account_soon", "day", day)
		case !in.Locked:
			v.Text = p.T("portal.inactive.app_soon", "name", in.Title, "day", day)
		default:
			v.Text = p.T("portal.inactive.app_locked", "name", in.Title, "day", day)
			if in.Restore != core.RestoreSelf || !acc.TOTP {
				// Also without a 2FA connected before the access was taken
				// away: connecting one now does not give it back.
				v.Advice = p.T("portal.inactive.by_it")
			} else {
				v.Restore = pathRestore + "?" + url.Values{"profile": {in.Profile}}.Encode()
				v.Label = p.T("portal.inactive.restore_label", "name", in.Title)
			}
		}
		if !in.Locked && p.InactiveSoon == "" {
			p.InactiveSoon = p.T("portal.inactive.banner")
		}
		p.Inactive = append(p.Inactive, v)
	}
}

// restorePage asks for the 2FA code that gives the access to an
// application back.
type restorePage struct {
	confirmPage
	Profile string
	Name    string
	Since   string
}

// restoreOf builds the page; it answers 404 for an application whose
// access the person cannot give back here.
func (h *Handler) restoreOf(w http.ResponseWriter, r *http.Request, who core.Caller, profile string) (restorePage, bool) {
	acc, err := h.core.PortalAccount(r.Context(), who)
	if err != nil {
		h.refused(w, r, err)
		return restorePage{}, false
	}
	var in *core.PortalInactive
	for i := range acc.Inactivity {
		if e := &acc.Inactivity[i]; e.Profile != "" && e.Profile == profile && e.Locked && e.Restore == core.RestoreSelf {
			in = e
		}
	}
	if in == nil || !acc.TOTP {
		h.Fail(w, r, http.StatusNotFound)
		return restorePage{}, false
	}
	cp, ok := h.startConfirm(w, r, who, &acc, "portal.inactive.restore_title", pathRestore+"?"+url.Values{"profile": {profile}}.Encode())
	if !ok {
		return restorePage{}, false
	}
	cp.setTitle(cp.T("portal.inactive.restore_title", "name", in.Title))
	return restorePage{confirmPage: cp, Profile: in.Profile, Name: in.Title, Since: cp.T("portal.inactive.restore_since", "day", cp.Catalog().Day(in.Date, cp.Now))}, true
}

// restoreForm shows the page of giving the access back.
func (h *Handler) restoreForm(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	if p, ok := h.restoreOf(w, r, who, r.URL.Query().Get("profile")); ok {
		h.render.Render(w, http.StatusOK, "restore", p)
	}
}

// restore gives the access back once the code confirms it.
func (h *Handler) restore(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	p, ok := h.restoreOf(w, r, who, r.PostForm.Get("profile"))
	if !ok {
		return
	}
	otp := otpField(r)
	if otp == "" {
		p.Error = p.T("portal.change.failed.code")
		h.render.Render(w, http.StatusUnauthorized, "restore", p)
		return
	}
	err := h.core.PortalRestoreAccess(r.Context(), who, p.Profile, otp)
	switch {
	case err == nil:
		web.Redirect(w, pathHome+"?notice=access_restored")
	case errors.Is(err, core.ErrCode):
		p.Error = p.T("portal.change.failed.code")
		h.render.Render(w, http.StatusUnauthorized, "restore", p)
	case errors.Is(err, core.ErrRestoreByAdmin), errors.Is(err, core.ErrNoTOTP):
		// The rule of the application or the 2FA changed meanwhile: the
		// account screen says what to do now.
		web.Redirect(w, pathHome)
	default:
		h.refused(w, r, err)
	}
}
