package admin

import (
	"errors"
	"html/template"
	"net/http"
	"strings"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// connectPage is the data of the two pages that connect 2FA of an
// administrator by a link (SPEC §19.2).
type connectPage struct {
	plainPage
	Username string
	// Link is the code from the link; it travels in a hidden field of the
	// second page and is never stored.
	Link string
	// KeyAccount and Secret are what the person types into the
	// authenticator application; shown once.
	KeyAccount string
	Secret     string
	// QR is the address of the secret as a QR code, an image inside the
	// page; QRSize is its side in pixels.
	QR     template.URL
	QRSize int
	Error  string
}

func (h *Handler) newConnect(w http.ResponseWriter, r *http.Request) connectPage {
	p := connectPage{plainPage: h.plain(w, r, "connect.title")}
	p.Back = pathConnect
	return p
}

func (h *Handler) connectPage(w http.ResponseWriter, r *http.Request) {
	h.render.Render(w, http.StatusOK, "connect", h.newConnect(w, r))
}

// connectForm reads the fields both steps share. It writes the answer
// and returns false when the form cannot be used.
func (h *Handler) connectForm(w http.ResponseWriter, r *http.Request) (connectPage, bool) {
	if !h.form(w, r) {
		return connectPage{}, false
	}
	p := h.newConnect(w, r)
	p.Username, p.Link = field(r, "username"), field(r, "link")
	if len(p.Username) > 256 || len(p.Link) > 128 {
		p.Username, p.Link = "", ""
	}
	if !h.cookies.CheckFormToken(r, r.PostForm.Get("csrf")) {
		p.Error = p.T("error.form")
		h.render.Render(w, http.StatusForbidden, "connect", p)
		return p, false
	}
	if p.Username == "" || p.Link == "" {
		p.Error = p.T("connect.invalid")
		h.render.Render(w, http.StatusForbidden, "connect", p)
		return p, false
	}
	return p, true
}

// keyAddress is the scheme of the address of a 2FA secret.
const keyAddress = "otpauth://"

// connectStart asks the core for a new secret and shows it once: as a QR
// code and as a key to type.
func (h *Handler) connectStart(w http.ResponseWriter, r *http.Request) {
	p, ok := h.connectForm(w, r)
	if !ok {
		return
	}
	en, err := h.core.AdminEnrollStart(r.Context(), h.anonymous(r), p.Username, p.Link)
	if err != nil {
		h.connectRefused(w, p, err)
		return
	}
	p.KeyAccount, p.Secret = en.Account, groupKey(en.Secret)
	if strings.HasPrefix(en.URI, keyAddress) {
		p.QR, p.QRSize, err = ui.QR(en.URI)
	}
	if err != nil || p.QR == "" {
		// The key as text is enough to connect the application.
		h.log.Error("QR code of a 2FA secret not drawn")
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
	err := h.core.AdminEnrollConfirm(r.Context(), h.anonymous(r), p.Username, p.Link, field(r, "otp"))
	switch {
	case err == nil:
		web.Redirect(w, pathSignIn+"?notice=connected")
	case errors.Is(err, core.ErrCode), errors.Is(err, core.ErrInvalid):
		// The secret is not shown again: the person already has it in the
		// application, or starts again with the same link.
		p.Error = p.T("connect.code_invalid")
		h.render.Render(w, http.StatusForbidden, "connect_key", p)
	default:
		h.connectRefused(w, p, err)
	}
}

func (h *Handler) connectRefused(w http.ResponseWriter, p connectPage, err error) {
	p.Link = ""
	switch {
	case errors.Is(err, core.ErrLink), errors.Is(err, core.ErrInvalid), errors.Is(err, core.ErrCode):
		p.Error = p.T("connect.invalid")
		h.render.Render(w, http.StatusForbidden, "connect", p)
	case errors.Is(err, core.ErrBusy):
		p.Error = p.T("signin.busy")
		h.render.Render(w, http.StatusServiceUnavailable, "connect", p)
	default:
		h.log.Warn("2FA connection not checked", "err", err)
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
