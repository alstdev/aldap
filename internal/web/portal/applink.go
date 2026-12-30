package portal

import (
	"errors"
	"net/http"
	"strconv"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Pages of a link for connecting 2FA to an account that signs in with the
// current work password (SPEC §35.4): the name and the code of the link,
// the notice when it is not read yet, the work password, the
// authenticator app. The password travels to the core once and appears in
// no page.
const (
	// pathAppLink is the address the link leads to; the code follows "#"
	// and never reaches the server with the address.
	pathAppLink = "/connect-app"
	// pathAppLinkNotice takes the acknowledgement of the notice.
	pathAppLinkNotice   = "/connect-app/notice"
	pathAppLinkPassword = "/connect-app/password" //nolint:gosec // G101: a route, not a credential
	pathAppLinkConfirm  = "/connect-app/confirm"
)

// appLinkKeyPage is the last step of the link: the secret for the app and
// its first code.
type appLinkKeyPage struct {
	linkPage
	secretView
}

func (h *Handler) newAppLink(w http.ResponseWriter, r *http.Request) linkPage {
	p := linkPage{page: h.start(w, r, "portal.app.title")}
	p.Back = pathAppLink
	if !p.ready {
		p.Error = p.T("portal.down")
	}
	return p
}

func (h *Handler) appLinkPage(w http.ResponseWriter, r *http.Request) {
	h.render.Render(w, http.StatusOK, "applink", h.newAppLink(w, r))
}

// appLinkForm reads the name and the code of the link from a form.
func (h *Handler) appLinkForm(w http.ResponseWriter, r *http.Request) (linkPage, bool) {
	return h.pairForm(w, r, "applink", h.newAppLink)
}

// appLinkRefused answers a refusal of a step of the link.
func (h *Handler) appLinkRefused(w http.ResponseWriter, p linkPage, err error, textKey string) {
	h.pairRefused(w, "applink", p, err, textKey)
}

// appLinkCheck is the first step: a right pair opens the page of the work
// password.
func (h *Handler) appLinkCheck(w http.ResponseWriter, r *http.Request) {
	p, ok := h.appLinkForm(w, r)
	if !ok {
		return
	}
	link, err := h.core.PortalTOTPLinkCheck(r.Context(), h.anonymous(r), p.Username, p.Code)
	switch {
	case err != nil:
		h.appLinkRefused(w, p, err, "portal.link.invalid")
	case link.Notice > 0:
		h.appLinkNotice(w, r, p)
	default:
		h.render.Render(w, http.StatusOK, "applink_password", p)
	}
}

// appLinkNotice shows the notice after a right pair: the form carries the
// pair on.
func (h *Handler) appLinkNotice(w http.ResponseWriter, r *http.Request, lp linkPage) {
	h.pairNotice(w, r, lp, noticeAppLink, func(err error) {
		h.appLinkRefused(w, lp, err, "portal.link.invalid")
	})
}

// appLinkNoticeAck records the acknowledgement and opens the page of the
// work password; the link stays valid.
func (h *Handler) appLinkNoticeAck(w http.ResponseWriter, r *http.Request) {
	p, ok := h.appLinkForm(w, r)
	if !ok {
		return
	}
	version, err := strconv.Atoi(field(r, "version", 10))
	if err != nil || version <= 0 {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	err = h.core.PortalLinkNotice(r.Context(), h.anonymous(r), core.LinkTOTP, p.Username, p.Code, version)
	switch {
	case err == nil:
		h.render.Render(w, http.StatusOK, "applink_password", p)
	case errors.Is(err, core.ErrNoticeChanged):
		h.appLinkNotice(w, r, p)
	default:
		h.appLinkRefused(w, p, err, "portal.link.invalid")
	}
}

// appLinkPassword is the second step: the core checks the work password
// with the directory once and gives the secret, which is shown once.
func (h *Handler) appLinkPassword(w http.ResponseWriter, r *http.Request) {
	p, ok := h.appLinkForm(w, r)
	if !ok {
		return
	}
	password := r.PostForm.Get("password")
	if password == "" || len(password) > maxPassword {
		p.Error = p.T("portal.applink.password.failed")
		h.render.Render(w, http.StatusUnauthorized, "applink_password", p)
		return
	}
	en, err := h.core.PortalTOTPLinkStart(r.Context(), h.anonymous(r), p.Username, p.Code, password)
	switch {
	case err == nil:
	case errors.Is(err, core.ErrCredentials):
		p.Error = p.T("portal.applink.password.failed")
		h.render.Render(w, http.StatusUnauthorized, "applink_password", p)
		return
	case errors.Is(err, core.ErrNoticeRequired):
		// A version of the notice was published between the steps.
		h.appLinkNotice(w, r, p)
		return
	case errors.Is(err, core.ErrUnavailable):
		// The directory did not answer: the link is right and stays valid.
		h.quiet.Warn("work password not checked", "err", err)
		p.Error = p.T("portal.applink.password.down")
		h.render.Render(w, http.StatusServiceUnavailable, "applink_password", p)
		return
	default:
		// The pair was right a moment ago.
		h.appLinkRefused(w, p, err, "portal.applink.refused")
		return
	}
	view, err := h.secret(en)
	if err != nil {
		h.quiet.Error("2FA secret not shown", "err", err)
		h.Fail(w, r, http.StatusInternalServerError)
		return
	}
	h.render.Render(w, http.StatusOK, "applink_key", appLinkKeyPage{linkPage: p, secretView: view})
}

// appLinkConfirm is the last step: the first code of the app connects it.
// After a refusal the secret is not shown again: the person has it in the
// app already, or takes the link from its first step.
func (h *Handler) appLinkConfirm(w http.ResponseWriter, r *http.Request) {
	p, ok := h.appLinkForm(w, r)
	if !ok {
		return
	}
	again := func() {
		p.Error = p.T("portal.app.failed.code")
		h.render.Render(w, http.StatusUnauthorized, "applink_key", appLinkKeyPage{linkPage: p})
	}
	otp := otpField(r)
	if otp == "" {
		again()
		return
	}
	switch err := h.core.PortalTOTPLinkConfirm(r.Context(), h.anonymous(r), p.Username, p.Code, otp); {
	case err == nil:
		web.Redirect(w, pathSignIn+"?notice=app-connected")
	case errors.Is(err, core.ErrCode):
		again()
	case errors.Is(err, core.ErrStep):
		// The secret waited too long: the work password is typed again.
		p.Error = p.T("portal.app.failed.expired")
		h.render.Render(w, http.StatusConflict, "applink_password", p)
	default:
		// A second click on «Connect» lands here too: the link is used up.
		h.appLinkRefused(w, p, err, "portal.applink.used")
	}
}
