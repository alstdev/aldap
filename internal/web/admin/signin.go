package admin

import (
	"errors"
	"net/http"
	"net/url"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// kindItem is one choice of the account kind on the sign-in page.
type kindItem struct {
	Href    string
	Label   string
	Current bool
}

// signInPage is the data of the sign-in page (SPEC §21.2).
type signInPage struct {
	plainPage
	// Kind is the chosen account kind; empty when nobody can sign in.
	Kind string
	// Kinds is the choice between the kinds; empty when there is one.
	Kinds         []kindItem
	Username      string
	UsernameHint  string
	PasswordLabel string
	PasswordHint  string
	// Connect shows the way to sign in with a link; FirstQuestion and
	// FirstLink are its texts.
	Connect                  bool
	FirstQuestion, FirstLink string
	// BrowserDays tells the script that the core keeps the browsers of
	// administrators; Browsers is the line under the form about it (SPEC
	// §39.10).
	BrowserDays int
	Browsers    string
	Notice      string
	Error       string
}

var (
	kindKeys   = map[string]string{core.KindDirectory: "signin.kind.directory", core.KindEmergency: "signin.kind.emergency"}
	noticeKeys = map[string]string{"out": "signin.notice.out", "ended": "signin.notice.ended", "connected": "signin.notice.connected",
		"link-done": "signin.notice.link_done", "console-password": "signin.notice.console_password"}
)

// newSignIn builds the sign-in page for the account kind asked for.
func (h *Handler) newSignIn(w http.ResponseWriter, r *http.Request, kind string) signInPage {
	p := signInPage{plainPage: h.plain(w, r, "signin.title")}
	p.Back = pathSignIn
	info, err := h.coreInfo(r)
	if err != nil {
		h.quiet.Warn("the core did not say who can sign in", "err", err)
		p.Error = p.T("error.unavailable")
		return p
	}
	p.NamePassword(info.DirectoryPassword)
	// The directory account comes first, as on the mockups.
	var kinds []string
	for _, k := range []string{core.KindDirectory, core.KindEmergency} {
		for _, have := range info.Kinds {
			if have == k {
				kinds = append(kinds, k)
			}
		}
	}
	if len(kinds) == 0 {
		p.Error = p.T("signin.none")
		return p
	}
	p.Kind = kinds[0]
	for _, k := range kinds {
		if k == kind {
			p.Kind = k
		}
	}
	if len(kinds) > 1 {
		for _, k := range kinds {
			p.Kinds = append(p.Kinds, kindItem{Href: pathSignIn + "?account=" + url.QueryEscape(k), Label: p.T(kindKeys[k]), Current: k == p.Kind})
		}
	}
	if p.Kind != kinds[0] {
		p.Back = pathSignIn + "?account=" + url.QueryEscape(p.Kind)
	}
	switch {
	case p.Kind == core.KindEmergency:
		p.UsernameHint = p.T("signin.username.hint.emergency")
		p.PasswordLabel, p.PasswordHint = p.T("signin.password.label.emergency"), p.T("signin.password.hint.emergency")
	case info.Password == core.PasswordConsole:
		p.UsernameHint = p.T("signin.username.hint.directory")
		p.PasswordLabel, p.PasswordHint = p.T("signin.password.label.console"), p.T("signin.password.hint.console")
		p.FirstQuestion, p.FirstLink = p.T("signin.first.question_console"), p.T("signin.first.link_console")
	default:
		p.UsernameHint = p.T("signin.username.hint.directory")
		p.PasswordLabel, p.PasswordHint = p.T("signin.password.label.directory"), p.T("signin.password.hint.directory")
		p.FirstQuestion, p.FirstLink = p.T("signin.first.question"), p.T("signin.first.link")
	}
	p.Connect = p.Kind == core.KindDirectory
	if p.BrowserDays = info.BrowserDays; p.BrowserDays > 0 && p.Connect {
		// The emergency administrator is not recorded.
		p.Browsers = p.N("signin.browsers", p.BrowserDays)
	}
	return p
}

func (h *Handler) signInPage(w http.ResponseWriter, r *http.Request) {
	// A browser that is signed in goes to the panel.
	if who := h.caller(r); who.Session != "" {
		if _, err := h.core.AdminSession(r.Context(), who); err == nil {
			web.Redirect(w, pathHome)
			return
		}
		h.cookies.ClearSession(w)
	}
	p := h.newSignIn(w, r, r.URL.Query().Get("account"))
	if key, ok := noticeKeys[r.URL.Query().Get("notice")]; ok && p.Error == "" {
		p.Notice = p.T(key)
	}
	h.render.Render(w, http.StatusOK, "signin", p)
}

// signIn checks the form and asks the core. Every refusal of the core
// reads the same, whatever its cause (SPEC §21.2).
func (h *Handler) signIn(w http.ResponseWriter, r *http.Request) {
	if !h.form(w, r) {
		return
	}
	p := h.newSignIn(w, r, r.PostForm.Get("account"))
	p.Username = field(r, "username")
	if len(p.Username) > 256 {
		p.Username = ""
	}
	if p.Kind == "" {
		h.render.Render(w, http.StatusServiceUnavailable, "signin", p)
		return
	}
	if !h.cookies.CheckFormToken(r, r.PostForm.Get("csrf")) {
		p.Error = p.T("error.form")
		h.render.Render(w, http.StatusForbidden, "signin", p)
		return
	}
	password, code, key := r.PostForm.Get("password"), field(r, "otp"), field(r, "key")
	if p.Username == "" || password == "" || code == "" || p.Kind != r.PostForm.Get("account") {
		p.Error = p.T("signin.failed")
		h.render.Render(w, http.StatusUnauthorized, "signin", p)
		return
	}
	if key == "" || len(key) > maxSessionKeyLen {
		// The script of the page did not create the key of the session:
		// no JavaScript, or a browser that cannot keep the key.
		p.Error = p.T("signin.key_failed")
		h.render.Render(w, http.StatusBadRequest, "signin", p)
		return
	}
	login, err := h.core.AdminLogin(r.Context(), h.anonymous(r), p.Kind, p.Username, password, code, key)
	switch {
	case err == nil:
		h.cookies.SetSession(w, login.Session, login.CSRF)
		if restricted(login.SessionInfo) {
			// The console password is past its age: its change comes first.
			toAccount(w)
			return
		}
		web.Redirect(w, pathHome)
	case errors.Is(err, core.ErrCredentials), errors.Is(err, core.ErrInvalid):
		p.Error = p.T("signin.failed")
		h.render.Render(w, http.StatusUnauthorized, "signin", p)
	case errors.Is(err, core.ErrSessionKey):
		p.Error = p.T("signin.key_failed")
		h.render.Render(w, http.StatusBadRequest, "signin", p)
	case errors.Is(err, core.ErrBusy):
		p.Error = p.T("signin.busy")
		h.render.Render(w, http.StatusServiceUnavailable, "signin", p)
	case errors.Is(err, core.ErrStopped):
		// The console password and the code were right: the directory
		// refuses the service account (SPEC §32.4).
		p.Error = p.T("signin.stopped")
		h.render.Render(w, http.StatusServiceUnavailable, "signin", p)
	default:
		h.quiet.Warn("sign-in not checked", "err", err)
		p.Error = p.T("error.unavailable")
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
	if err := h.core.AdminLogout(r.Context(), who); err != nil && !errors.Is(err, core.ErrSession) {
		// The browser forgets the session either way; in the core it ends
		// by its idle time.
		h.quiet.Warn("sign-out not confirmed by the core", "err", err)
	}
	h.cookies.ClearSession(w)
	web.Redirect(w, pathSignIn+"?notice=out")
}
