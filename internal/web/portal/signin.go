package portal

import (
	"errors"
	"net/http"
	"strings"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// signInPage is the data of the sign-in page (SPEC §22.1).
type signInPage struct {
	*page
	Username string
	// Code puts the field of the 2FA code next to the password (SPEC
	// §35.4); CodeHint says when to leave it empty, CodeRequired that it
	// never is.
	Code         bool
	CodeHint     string
	CodeRequired bool
	// OwnPasswords: some people sign in with a password set here.
	OwnPasswords bool
	// PasswordHint says which password the page takes.
	PasswordHint string
	// Next names the page the sign-in started at (nextOf).
	Next string
}

// noticeKeys are the notices a redirect to the sign-in page may ask for.
var noticeKeys = map[string]string{"out": "signin.notice.out", "ended": "signin.notice.ended", "saved": "portal.signin.saved",
	"app-connected": "portal.applink.connected"}

func (h *Handler) newSignIn(w http.ResponseWriter, r *http.Request) signInPage {
	p := signInPage{page: h.start(w, r, "signin.title")}
	p.Back, p.Body = pathSignIn, signInClass
	if !p.ready {
		p.Error = p.T("portal.down")
		return p
	}
	p.Code, p.OwnPasswords, p.PasswordHint = p.info.DirectoryCode, !directoryOnly(p.info), p.T(passwordHint(p.info))
	switch {
	case !p.Code:
	case p.OwnPasswords:
		p.CodeHint = p.T("portal.signin.code.optional")
	case p.info.SelfEnroll:
		p.CodeHint = p.T("portal.signin.code.window")
	default:
		p.CodeHint, p.CodeRequired = p.T("signin.otp.hint"), true
	}
	return p
}

// passwordHint is the key of the hint under the password (SPEC §40.4): it
// says which passwords the page takes now, the same to everybody.
func passwordHint(info core.PortalInfo) string {
	switch {
	case info.Standalone:
		return "portal.signin.password.account"
	case directoryOnly(info):
		return "portal.applink.password.hint"
	case info.Transition, info.DirectoryCode:
		return "portal.signin.password.either"
	}
	return "portal.signin.password.hint"
}

// failed is the one text of every refused sign-in.
func (p *signInPage) failed() string {
	if p.Code {
		return p.T("portal.signin.failed_code")
	}
	return p.T("portal.signin.failed")
}

func (h *Handler) signInPage(w http.ResponseWriter, r *http.Request) {
	// A browser that is signed in goes on to its page.
	if who := h.caller(r); who.Session != "" {
		sess, err := h.extend(w, r, who)
		switch {
		case err == nil:
			web.Redirect(w, stepPath(sess.Step))
			return
		case errors.Is(err, core.ErrSession):
			h.cookies.ClearSession(w)
		}
	}
	p := h.newSignIn(w, r)
	p.Next = nextOf(r.URL.Query().Get(keyNext))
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
	p.Next = nextOf(r.PostForm.Get(keyNext))
	if !p.ready {
		h.render.Render(w, http.StatusServiceUnavailable, "signin", p)
		return
	}
	if !h.cookies.CheckFormToken(r, r.PostForm.Get("csrf")) {
		p.Error = p.T("error.form")
		h.render.Render(w, http.StatusForbidden, "signin", p)
		return
	}
	password, code := r.PostForm.Get("password"), ""
	if p.Code {
		// Anything but six digits is no code; an empty field is allowed.
		code = otpField(r)
		if code == "" && strings.TrimSpace(r.PostForm.Get("otp")) != "" {
			p.Error = p.T("portal.signin.code.format")
			h.render.Render(w, http.StatusBadRequest, "signin", p)
			return
		}
	}
	if p.Username == "" || password == "" || len(password) > maxPassword {
		p.Error = p.failed()
		h.render.Render(w, http.StatusUnauthorized, "signin", p)
		return
	}
	login, err := h.core.PortalLogin(r.Context(), h.anonymous(r), p.Username, password, code, field(r, "key", maxKey))
	switch {
	case err == nil:
		// A session that waits for the 2FA code or for the first own
		// password opens the page of that step only.
		h.cookies.SetSession(w, login.Session, login.CSRF)
		web.Redirect(w, afterStep(login.Step, p.Next))
	case errors.Is(err, core.ErrCredentials), errors.Is(err, core.ErrInvalid):
		p.Error = p.failed()
		h.render.Render(w, http.StatusUnauthorized, "signin", p)
	case errors.Is(err, core.ErrSessionKey):
		// The form did not come from the script of the page.
		p.Error = p.T("error.form")
		h.render.Render(w, http.StatusBadRequest, "signin", p)
	case errors.Is(err, core.ErrTOTPRequired):
		// An account with a role in the console signs in only with a code
		// from an app connected with a link (SPEC §32.1).
		p.setTitle(p.T("portal.nocode.title"))
		p.Body = bodyClass // no step of the sign-in: no strap
		h.render.Render(w, http.StatusForbidden, "nocode", p)
	case errors.Is(err, core.ErrBusy):
		p.Error = p.T("signin.busy")
		h.render.Render(w, http.StatusServiceUnavailable, "signin", p)
	case errors.Is(err, core.ErrStopped):
		// The directory refuses the service account (SPEC §32.4); the
		// same answer for every name.
		p.Error = p.T("portal.signin.unavailable")
		h.render.Render(w, http.StatusServiceUnavailable, "signin", p)
	default:
		h.quiet.Warn("sign-in not checked", "err", err)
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
		h.quiet.Warn("sign-out not confirmed by the core", "err", err)
	}
	h.cookies.ClearSession(w)
	if r.PostForm.Get("then") == "sign-in" {
		// «Sign in with another account»: nobody was signed in yet.
		web.Redirect(w, pathSignIn)
		return
	}
	web.Redirect(w, pathSignIn+"?notice=out")
}

// codePage is the data of the second step of a sign-in.
type codePage struct {
	*page
	// Next is "password" when the sign-in started at «Change password».
	Next string
}

func (h *Handler) newCode(w http.ResponseWriter, r *http.Request, who core.Caller, next string) codePage {
	p := codePage{page: h.start(w, r, "signin.title"), Next: nextOf(next)}
	p.Back, p.Body = pathCode, signInClass
	p.CSRF = who.CSRF
	return p
}

// codePage asks for the 2FA code of an account with a connected
// authenticator application. The session of the first step opens this
// page only.
func (h *Handler) codePage(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, core.StepTOTP)
	if !ok {
		return
	}
	h.render.Render(w, http.StatusOK, "code", h.newCode(w, r, who, r.URL.Query().Get(keyNext)))
}

// code sends the 2FA code to the core. A right code replaces the session
// of the first step with a new one, so an identifier issued before the
// code never opens the account.
func (h *Handler) code(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, core.StepTOTP)
	if !ok {
		return
	}
	p := h.newCode(w, r, who, r.PostForm.Get(keyNext))
	otp := otpField(r)
	if otp == "" {
		p.Error = p.T("portal.code.invalid")
		h.render.Render(w, http.StatusUnauthorized, "code", p)
		return
	}
	login, err := h.core.PortalCode(r.Context(), who, otp)
	switch {
	case err == nil:
		h.cookies.SetSession(w, login.Session, login.CSRF)
		web.Redirect(w, afterStep(login.Step, p.Next))
	case errors.Is(err, core.ErrCode), errors.Is(err, core.ErrCredentials), errors.Is(err, core.ErrInvalid):
		p.Error = p.T("portal.code.invalid")
		h.render.Render(w, http.StatusUnauthorized, "code", p)
	case errors.Is(err, core.ErrBusy):
		p.Error = p.T("signin.busy")
		h.render.Render(w, http.StatusServiceUnavailable, "code", p)
	default:
		// The session of the first step ended: the account was locked
		// after wrong codes, or its password changed meanwhile.
		h.refused(w, r, err)
	}
}
