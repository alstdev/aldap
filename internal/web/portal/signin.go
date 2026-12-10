package portal

import (
	"errors"
	"net/http"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// signInPage is the data of the sign-in page (SPEC §22.1).
type signInPage struct {
	*page
	Username string
	// Transition shows the hint of the transition period.
	Transition bool
}

// noticeKeys are the notices a redirect to the sign-in page may ask for.
var noticeKeys = map[string]string{"out": "signin.notice.out", "ended": "signin.notice.ended", "saved": "portal.signin.saved"}

func (h *Handler) newSignIn(w http.ResponseWriter, r *http.Request) signInPage {
	p := signInPage{page: h.start(w, r, "signin.title")}
	p.Back = pathSignIn
	if !p.ready {
		p.Error = p.T("portal.down")
		return p
	}
	p.Transition = p.info.Transition
	return p
}

func (h *Handler) signInPage(w http.ResponseWriter, r *http.Request) {
	// A browser that is signed in goes on to its page.
	if who := h.caller(r); who.Session != "" {
		sess, err := h.core.PortalSession(r.Context(), who)
		switch {
		case err == nil:
			web.Redirect(w, stepPath(sess.Step))
			return
		case errors.Is(err, core.ErrSession):
			h.cookies.ClearSession(w)
		}
	}
	p := h.newSignIn(w, r)
	if key, ok := noticeKeys[r.URL.Query().Get("notice")]; ok && p.Error == "" {
		p.Notice = p.T(key)
	}
	h.render.Render(w, http.StatusOK, "signin", p)
}

// signIn checks the form and asks the core. Every refusal of the core
// reads the same, whatever its cause, and the page adds nothing that
// depends on the account (SPEC §22.2).
func (h *Handler) signIn(w http.ResponseWriter, r *http.Request) {
	if !h.form(w, r) {
		return
	}
	p := h.newSignIn(w, r)
	p.Username = field(r, "username", maxName)
	if !p.ready {
		h.render.Render(w, http.StatusServiceUnavailable, "signin", p)
		return
	}
	if !h.cookies.CheckFormToken(r, r.PostForm.Get("csrf")) {
		p.Error = p.T("error.form")
		h.render.Render(w, http.StatusForbidden, "signin", p)
		return
	}
	password := r.PostForm.Get("password")
	if p.Username == "" || password == "" || len(password) > maxPassword {
		p.Error = p.T("portal.signin.failed")
		h.render.Render(w, http.StatusUnauthorized, "signin", p)
		return
	}
	login, err := h.core.PortalLogin(r.Context(), h.anonymous(r), p.Username, password)
	switch {
	case err == nil && login.Step == core.StepTOTP:
		// The step of the 2FA code has no page yet: the half-open session
		// ends and the person is told that sign-in is not possible now.
		who := h.anonymous(r)
		who.Session, who.CSRF = login.Session, login.CSRF
		if err := h.core.PortalLogout(r.Context(), who); err != nil {
			h.log.Warn("half-open session not ended", "err", err)
		}
		p.Error = p.T("portal.down")
		h.render.Render(w, http.StatusServiceUnavailable, "signin", p)
	case err == nil:
		h.cookies.SetSession(w, login.Session, login.CSRF)
		web.Redirect(w, stepPath(login.Step))
	case errors.Is(err, core.ErrCredentials), errors.Is(err, core.ErrInvalid):
		p.Error = p.T("portal.signin.failed")
		h.render.Render(w, http.StatusUnauthorized, "signin", p)
	case errors.Is(err, core.ErrBusy):
		p.Error = p.T("signin.busy")
		h.render.Render(w, http.StatusServiceUnavailable, "signin", p)
	default:
		h.log.Warn("sign-in not checked", "err", err)
		p.Error = p.T("portal.down")
		h.render.Render(w, http.StatusServiceUnavailable, "signin", p)
	}
}

// signOut ends the session in the core and in the browser.
func (h *Handler) signOut(w http.ResponseWriter, r *http.Request) {
	if !h.form(w, r) {
		return
	}
	who := h.caller(r)
	if who.Session == "" {
		web.Redirect(w, pathSignIn)
		return
	}
	if !h.cookies.CheckSessionToken(r, r.PostForm.Get("csrf")) {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	if err := h.core.PortalLogout(r.Context(), who); err != nil && !errors.Is(err, core.ErrSession) {
		// The browser forgets the session either way; in the core it ends
		// by its idle time.
		h.log.Warn("sign-out not confirmed by the core", "err", err)
	}
	h.cookies.ClearSession(w)
	web.Redirect(w, pathSignIn+"?notice=out")
}
