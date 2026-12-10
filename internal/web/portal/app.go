package portal

import (
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// appPage is the data of the page that connects an authenticator
// application (SPEC §19.4, §22.1).
type appPage struct {
	*page
	// Secret is the key in groups of four characters, Label the name of
	// the entry and URI the address an application on the same device
	// opens. They are shown once, in the answer that created the secret;
	// without them the page shows the form alone.
	Secret string
	Label  string
	URI    template.URL
	// QR is the address of the secret as a QR code, an image inside the
	// page; QRSize is its side in pixels.
	QR     template.URL
	QRSize int
}

func (h *Handler) newApp(w http.ResponseWriter, r *http.Request, who core.Caller) appPage {
	p := appPage{page: h.start(w, r, "portal.app.title")}
	p.Back = pathHome
	p.CSRF = who.CSRF
	return p
}

// appPage has nothing to show: a secret appears only in the answer of
// the form that created it.
func (h *Handler) appPage(w http.ResponseWriter, _ *http.Request) {
	web.Redirect(w, pathHome)
}

// keyAddress is the scheme of the address of a 2FA secret.
const keyAddress = "otpauth://"

// appStart asks the core for a new secret and shows it once: as a QR
// code, as an address for an application on the same device and as a
// key to type.
func (h *Handler) appStart(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	en, err := h.core.PortalTOTPStart(r.Context(), who)
	switch {
	case errors.Is(err, core.ErrConflict):
		// An application is connected already: the account page says so.
		web.Redirect(w, pathHome)
		return
	case err != nil:
		h.refused(w, r, err)
		return
	}
	u, err := url.Parse(en.URI)
	if err != nil || !strings.HasPrefix(en.URI, keyAddress) || en.Secret == "" {
		h.log.Error("the core gave no usable 2FA secret")
		h.Fail(w, r, http.StatusInternalServerError)
		return
	}
	p := h.newApp(w, r, who)
	if p.QR, p.QRSize, err = ui.QR(en.URI); err != nil {
		h.log.Error("QR code not drawn", "err", err)
		h.Fail(w, r, http.StatusInternalServerError)
		return
	}
	//nolint:gosec // G203: the address comes from the core and has the scheme of a 2FA secret
	p.URI = template.URL(en.URI)
	p.Label, p.Secret = strings.TrimPrefix(u.Path, "/"), groupKey(en.Secret)
	h.render.Render(w, http.StatusOK, "app", p)
}

// appConfirm connects the secret with the password and the first code of
// the application. After a refusal the secret is not shown again: the
// person has it in the application already, or starts again.
func (h *Handler) appConfirm(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	p := h.newApp(w, r, who)
	password, otp := r.PostForm.Get("password"), otpField(r)
	switch {
	case password == "" || len(password) > maxPassword:
		p.Error = p.T("portal.app.failed.password")
		h.render.Render(w, http.StatusUnauthorized, "app", p)
		return
	case otp == "":
		p.Error = p.T("portal.app.failed.code")
		h.render.Render(w, http.StatusUnauthorized, "app", p)
		return
	}
	err := h.core.PortalTOTPConfirm(r.Context(), who, password, otp)
	switch {
	case err == nil:
		web.Redirect(w, pathHome+"?notice=connected")
	case errors.Is(err, core.ErrConflict):
		web.Redirect(w, pathHome)
	case errors.Is(err, core.ErrCredentials):
		p.Error = p.T("portal.app.failed.password")
		h.render.Render(w, http.StatusUnauthorized, "app", p)
	case errors.Is(err, core.ErrCode), errors.Is(err, core.ErrInvalid):
		p.Error = p.T("portal.app.failed.code")
		h.render.Render(w, http.StatusUnauthorized, "app", p)
	case errors.Is(err, core.ErrNotFound):
		// The secret waited too long or was replaced by a newer one.
		p.Error = p.T("portal.app.failed.expired")
		h.render.Render(w, http.StatusConflict, "app", p)
	default:
		h.refused(w, r, err)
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
