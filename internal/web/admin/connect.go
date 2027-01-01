package admin

import (
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// connectPage is the data of the pages of a console link (SPEC §19.2,
// §32.1, §32.2): the name and the code of the link, the console password
// (vault and standalone) and the authenticator app.
type connectPage struct {
	plainPage
	// Console: the link sets the console password (Info.Password).
	Console  bool
	Username string
	// Link is the code from the link; it travels in a hidden field of the
	// next pages and is never stored.
	Link string
	// Step is the number of the step of two the page is, 0 without steps.
	Step int
	// Account and MinLength belong to the page of the console password;
	// Code asks there for a code from the app connected with a link.
	Account   string
	MinLength int
	Code      bool
	// Secret is what the person types into the authenticator app; shown
	// once.
	Secret string
	// QR is the address of the secret as a QR code, an image inside the
	// page; QRSize is its side in pixels.
	QR     template.URL
	QRSize int
	Error  string
}

func (h *Handler) newConnect(w http.ResponseWriter, r *http.Request) connectPage {
	p := connectPage{plainPage: h.plain(w, r, "connect.title")}
	if info, err := h.coreInfo(r); err == nil && info.Password == core.PasswordConsole {
		p.Console = true
		p.Title = p.T("connect.console.title") + " · " + p.T("brand.name")
	}
	return p
}

func (h *Handler) connectPage(w http.ResponseWriter, r *http.Request) {
	h.render.Render(w, http.StatusOK, "connect", h.newConnect(w, r))
}

// Bounds of the fields of a console link.
const (
	maxUsername   = 256
	maxLinkCode   = 128
	maxPassword   = 1024
	maxShownLimit = 1024
)

// connectForm reads the fields every step shares. It writes the answer
// and returns false when the form cannot be used.
func (h *Handler) connectForm(w http.ResponseWriter, r *http.Request) (connectPage, bool) {
	if !h.form(w, r) {
		return connectPage{}, false
	}
	p := h.newConnect(w, r)
	p.Username, p.Link = field(r, "username"), field(r, "link")
	if len(p.Username) > maxUsername || len(p.Link) > maxLinkCode {
		p.Username, p.Link = "", ""
	}
	if !h.cookies.CheckFormToken(r, r.PostForm.Get("csrf")) {
		p.Error = p.T("error.form")
		h.render.Render(w, http.StatusForbidden, "connect", p)
		return p, false
	}
	if p.Username == "" || p.Link == "" {
		p.Link = ""
		p.Error = p.T("connect.invalid")
		h.render.Render(w, http.StatusForbidden, "connect", p)
		return p, false
	}
	return p, true
}

// keyAddress is the scheme of the address of a 2FA secret.
const keyAddress = "otpauth://"

// connectStart checks the link: a link that sets the console password
// asks for it first; otherwise the page of the app follows.
func (h *Handler) connectStart(w http.ResponseWriter, r *http.Request) {
	p, ok := h.connectForm(w, r)
	if !ok {
		return
	}
	steps, err := h.core.AdminLinkCheck(r.Context(), h.anonymous(r), p.Username, p.Link)
	if err != nil {
		h.connectRefused(w, p, err)
		return
	}
	if !steps.Password {
		h.connectApp(w, r, p)
		return
	}
	p.Account, p.MinLength, p.Code = steps.Account, steps.MinLength, steps.Code
	h.passwordStep(w, p, http.StatusOK)
}

// passwordStep renders the page of the console password: the first of
// two steps, or the only one with a code when the app is connected.
func (h *Handler) passwordStep(w http.ResponseWriter, p connectPage, status int) {
	p.Step = 0
	if !p.Code {
		p.Step = 1
	}
	h.render.Render(w, status, "connect_password", p)
}

// connectPassword sends the console password, with a code when the app
// is connected with a link; the page of the app follows when it is not.
func (h *Handler) connectPassword(w http.ResponseWriter, r *http.Request) {
	p, ok := h.connectForm(w, r)
	if !ok {
		return
	}
	password, repeat := r.PostForm.Get("password"), r.PostForm.Get("repeat")
	// The account, the length and whether a code is asked only shape the
	// page again after a refusal; the core checks everything itself.
	p.Account, p.Code = field(r, "account"), r.PostForm.Get("with_code") == "1"
	if n, err := strconv.Atoi(field(r, "min_length")); err == nil && n > 0 && n <= maxShownLimit {
		p.MinLength = n
	}
	if len(p.Account) > maxUsername {
		p.Account = ""
	}
	again := func(text string, status int) {
		p.Error = text
		h.passwordStep(w, p, status)
	}
	switch {
	case password == "" || repeat == "":
		again(p.T("connect.password.error.empty"), http.StatusBadRequest)
		return
	case password != repeat:
		again(p.T("connect.password.error.mismatch"), http.StatusBadRequest)
		return
	case len(password) > maxPassword:
		again(p.T("connect.password.error.rules"), http.StatusBadRequest)
		return
	}
	done, err := h.core.AdminLinkPassword(r.Context(), h.anonymous(r), p.Username, p.Link, password, field(r, "otp"))
	var ce *core.Error
	switch {
	case err == nil && done:
		web.Redirect(w, pathSignIn+"?notice=link-done")
	case err == nil:
		p.Step = 2
		h.connectApp(w, r, p)
	case errors.Is(err, core.ErrPolicy) && errors.As(err, &ce):
		again(policyText(p.Page, p.MinLength, ce), http.StatusBadRequest)
	case errors.Is(err, core.ErrCode):
		again(p.T("connect.password.error.code"), http.StatusForbidden)
	default:
		h.connectRefused(w, p, err)
	}
}

// policyText is the text of a console password the policy refused, by
// the first rule it names.
func policyText(p *ui.Page, minLength int, refusal *core.Error) string {
	for _, r := range refusal.Rules {
		switch r {
		case core.RuleOrgWords:
			return p.T("connect.password.error.org_words", "words", strings.Join(refusal.Words, ", "))
		case core.RuleOtherPassword, core.RuleAppPassword, core.RuleHistory, core.RuleBreached:
			return p.T("connect.password.error." + r)
		case "min_length":
			if minLength > 0 {
				return p.N("connect.password.error.min_length", minLength)
			}
		}
	}
	return p.T("connect.password.error.rules")
}

// connectApp asks the core for a new secret and shows it once: as a QR
// code and as a key to type.
func (h *Handler) connectApp(w http.ResponseWriter, r *http.Request, p connectPage) {
	en, err := h.core.AdminLinkAppStart(r.Context(), h.anonymous(r), p.Username, p.Link)
	if err != nil {
		h.connectRefused(w, p, err)
		return
	}
	p.Secret = groupKey(en.Secret)
	if strings.HasPrefix(en.URI, keyAddress) {
		p.QR, p.QRSize, err = ui.QR(en.URI)
	}
	if err != nil || p.QR == "" {
		// The key as text is enough to connect the app.
		h.quiet.Error("QR code of a 2FA secret not drawn")
		p.QR, p.QRSize = "", 0
	}
	h.render.Render(w, http.StatusOK, "connect_key", p)
}

// connectConfirm sends the first code of the new secret to the core.
func (h *Handler) connectConfirm(w http.ResponseWriter, r *http.Request) {
	p, ok := h.connectForm(w, r)
	if !ok {
		return
	}
	if field(r, "step") == "2" {
		p.Step = 2
	}
	err := h.core.AdminLinkAppConfirm(r.Context(), h.anonymous(r), p.Username, p.Link, field(r, "otp"))
	switch {
	case err == nil && p.Console:
		web.Redirect(w, pathSignIn+"?notice=link-done")
	case err == nil:
		web.Redirect(w, pathSignIn+"?notice=connected")
	case errors.Is(err, core.ErrCode), errors.Is(err, core.ErrInvalid):
		// The secret is not shown again: the person already has it in the
		// app, or starts again with the same link.
		p.Error = p.T("connect.code_invalid")
		h.render.Render(w, http.StatusForbidden, "connect_key", p)
	default:
		h.connectRefused(w, p, err)
	}
}

func (h *Handler) connectRefused(w http.ResponseWriter, p connectPage, err error) {
	p.Link = ""
	switch {
	case errors.Is(err, core.ErrStep):
		p.Error = p.T("connect.again")
		h.render.Render(w, http.StatusConflict, "connect", p)
	case errors.Is(err, core.ErrLink), errors.Is(err, core.ErrInvalid), errors.Is(err, core.ErrCode):
		p.Error = p.T("connect.invalid")
		h.render.Render(w, http.StatusForbidden, "connect", p)
	case errors.Is(err, core.ErrBusy):
		p.Error = p.T("signin.busy")
		h.render.Render(w, http.StatusServiceUnavailable, "connect", p)
	default:
		h.quiet.Warn("admin panel link not checked", "err", err)
		p.Error = p.T("error.unavailable")
		h.render.Render(w, http.StatusServiceUnavailable, "connect", p)
	}
}

// groupKey writes a key in groups of four characters, which are easier
// to type.
func groupKey(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}
