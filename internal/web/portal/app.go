package portal

import (
	"errors"
	"fmt"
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
	secretView
	// First marks the step of a sign-in with the work password alone
	// (SPEC §35.4): the password was checked a moment ago, so the first
	// code is enough. Begin is the page before the secret.
	First, Begin bool
}

// secretView is a new 2FA secret as a page shows it, once.
type secretView struct {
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

func (h *Handler) newApp(w http.ResponseWriter, r *http.Request, who core.Caller, sess core.PortalSession) appPage {
	p := appPage{page: h.start(w, r, "portal.app.title"), First: sess.Step == core.StepConnectApp}
	p.Back = pathHome
	if p.First {
		p.Back, p.Home = pathApp, pathSignIn
	}
	p.CSRF = who.CSRF
	return p
}

// appPage begins the step of a sign-in that connects the application. A
// session that is signed in has nothing to see: a secret appears only in
// the answer of the form that created it.
func (h *Handler) appPage(w http.ResponseWriter, r *http.Request) {
	who, sess, ok := h.session(w, r, core.StepConnectApp)
	if !ok {
		return
	}
	p := h.newApp(w, r, who, sess)
	p.Begin = true
	h.render.Render(w, http.StatusOK, "app", p)
}

// keyAddress is the scheme of the address of a 2FA secret.
const keyAddress = "otpauth://"

// appStart asks the core for a new secret and shows it once: as a QR
// code, as an address for an application on the same device and as a
// key to type.
func (h *Handler) appStart(w http.ResponseWriter, r *http.Request) {
	who, sess, ok := h.sessionForm(w, r, "", core.StepConnectApp)
	if !ok {
		return
	}
	create := h.core.PortalTOTPStart
	if sess.Step == core.StepConnectApp {
		create = h.core.PortalEnrolStart
	}
	en, err := create(r.Context(), who)
	switch {
	case errors.Is(err, core.ErrConflict):
		// An application is connected already: the account page says so.
		web.Redirect(w, pathHome)
		return
	case errors.Is(err, core.ErrAddress):
		h.moved(w)
		return
	case err != nil:
		h.refused(w, r, err)
		return
	}
	p := h.newApp(w, r, who, sess)
	if p.secretView, err = h.secret(en); err != nil {
		h.quiet.Error("2FA secret not shown", "err", err)
		h.Fail(w, r, http.StatusInternalServerError)
		return
	}
	h.render.Render(w, http.StatusOK, "app", p)
}

// secret prepares a new 2FA secret of the core for a page: the QR code,
// the address for an application on the same device and the key to type.
func (h *Handler) secret(en core.Enrolment) (v secretView, err error) {
	u, err := url.Parse(en.URI)
	if err != nil || !strings.HasPrefix(en.URI, keyAddress) || en.Secret == "" {
		return v, errors.New("the core gave no usable 2FA secret")
	}
	if v.QR, v.QRSize, err = ui.QR(en.URI); err != nil {
		return secretView{}, fmt.Errorf("QR code not drawn: %w", err)
	}
	//nolint:gosec // G203: the address comes from the core and has the scheme of a 2FA secret
	v.URI = template.URL(en.URI)
	v.Label, v.Secret = strings.TrimPrefix(u.Path, "/"), groupKey(en.Secret)
	return v, nil
}

// appConfirm connects the secret with the password and the first code of
// the application; the step of a sign-in needs the code alone. After a
// refusal the secret is not shown again: the person has it in the
// application already, or starts again.
func (h *Handler) appConfirm(w http.ResponseWriter, r *http.Request) {
	who, sess, ok := h.sessionForm(w, r, "", core.StepConnectApp)
	if !ok {
		return
	}
	p := h.newApp(w, r, who, sess)
	password, otp := r.PostForm.Get("password"), otpField(r)
	switch {
	case !p.First && (password == "" || len(password) > maxPassword):
		p.Error = p.T("portal.app.failed.password")
		h.render.Render(w, http.StatusUnauthorized, "app", p)
		return
	case otp == "":
		p.Error = p.T("portal.app.failed.code")
		h.render.Render(w, http.StatusUnauthorized, "app", p)
		return
	}
	var err error
	if p.First {
		err = h.core.PortalEnrolConfirm(r.Context(), who, otp)
	} else {
		err = h.core.PortalTOTPConfirm(r.Context(), who, password, otp)
	}
	switch {
	case err == nil && p.First:
		// The core ended the session: the next sign-in takes a code.
		h.cookies.ClearSession(w)
		web.Redirect(w, pathSignIn+"?notice=app-connected")
	case err == nil:
		web.Redirect(w, pathHome+"?notice=connected")
	case errors.Is(err, core.ErrConflict):
		web.Redirect(w, pathHome)
	case errors.Is(err, core.ErrAddress):
		h.moved(w)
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
