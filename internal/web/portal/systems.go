package portal

// This file: the systems outside that show the person the own sign-in
// requests (SPEC §36.7): the list on the account screen, the one-time code
// that connects a system and the end of a connection. The code is made
// only for a 2FA code, signed by the browser; ending a connection only
// takes something away, so it asks for no code.

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Addresses of the connected systems.
const (
	pathSystemNew    = "/systems/new"
	pathSystemRemove = "/systems/remove"
)

// maxSystem bounds the name of a system in an address or a form.
const maxSystem = 128

// systemView is a system on the account screen.
type systemView struct {
	Name string
	// Does says what the system does and Gets what it is told about the
	// person; State whether and when it was connected.
	Does, Gets, State string
	// Href opens the only action the system has; empty for one the
	// administrator set up and while there is no 2FA.
	Href, Action, Label string
	// Hint says what the person needs first.
	Hint string
}

// systemFields are the texts of what a system is told about the person.
var systemFields = map[string]string{"login": "portal.systems.field.login", "name": "portal.systems.field.name", "mail": "portal.systems.field.mail"}

// systems puts the systems on the account screen.
func (p *accountPage) systems(acc *core.PortalAccount) {
	for i := range acc.Systems {
		p.Systems = append(p.Systems, p.systemView(&acc.Systems[i], acc.TOTP))
	}
}

func (p *page) systemView(s *core.PortalSystem, totp bool) systemView {
	v := systemView{Name: s.Name, Does: p.T("portal.systems.shows"), State: p.T("portal.systems.admin")}
	if s.Decides {
		v.Does = p.T("portal.systems.decides")
	}
	var fields []string
	for _, f := range s.Fields {
		if key, ok := systemFields[f]; ok {
			fields = append(fields, p.T(key))
		}
	}
	if len(fields) > 0 {
		v.Gets = p.T("portal.systems.gets", "fields", strings.Join(fields, ", "))
	}
	if !s.Pairs {
		return v
	}
	q := "?" + url.Values{"system": {s.Name}}.Encode()
	switch {
	case s.Since != nil:
		v.State = p.T("portal.systems.since", "day", p.Catalog().Day(*s.Since, p.Now))
		v.Href, v.Action, v.Label = pathSystemRemove+q, p.T("portal.systems.remove_action"), p.T("portal.systems.remove_label", "name", s.Name)
	case totp:
		v.State = p.T("portal.systems.none")
		v.Href, v.Action, v.Label = pathSystemNew+q, p.T("portal.systems.connect"), p.T("portal.systems.connect_label", "name", s.Name)
	default:
		v.State, v.Hint = p.T("portal.systems.none"), p.T("portal.systems.no_app")
	}
	return v
}

// systemPage asks to confirm the connection of a system or its end.
type systemPage struct {
	confirmPage
	System systemView
	// Decides: the person can answer requests in the system.
	Decides bool
	// Sign is what the browser signs the request for a code with.
	Sign signing
}

// systemShownPage shows the code of a connection once.
type systemShownPage struct {
	*page
	Name, Code, Until string
	// Decides: whoever enters the code can answer as the person.
	Decides bool
}

// systemOf returns the account of the person and the system of name, which
// is one the person connects. It answers 404 for any other name.
func (h *Handler) systemOf(w http.ResponseWriter, r *http.Request, who core.Caller, name string) (core.PortalAccount, core.PortalSystem, bool) {
	acc, err := h.core.PortalAccount(r.Context(), who)
	if err != nil {
		h.refused(w, r, err)
		return acc, core.PortalSystem{}, false
	}
	if name != "" && len(name) <= maxSystem {
		for _, s := range acc.Systems {
			if s.Pairs && s.Name == name {
				return acc, s, true
			}
		}
	}
	h.Fail(w, r, http.StatusNotFound)
	return acc, core.PortalSystem{}, false
}

// systemPageOf builds the page of a system. A system in another state than
// the page is about leads home, where its state is shown: another tab was
// faster.
func (h *Handler) systemPageOf(w http.ResponseWriter, r *http.Request, who core.Caller, name, path, title string) (systemPage, bool) {
	acc, s, ok := h.systemOf(w, r, who, name)
	if !ok {
		return systemPage{}, false
	}
	connect := path == pathSystemNew
	if connect != (s.Since == nil) || connect && !acc.TOTP {
		web.Redirect(w, pathHome)
		return systemPage{}, false
	}
	cp, ok := h.startConfirm(w, r, who, &acc, title, path+"?"+url.Values{"system": {s.Name}}.Encode())
	if !ok {
		return systemPage{}, false
	}
	cp.setTitle(cp.T(title, "name", s.Name))
	p := systemPage{confirmPage: cp, System: cp.systemView(&s, acc.TOTP), Decides: s.Decides}
	if connect {
		p.Sign, ok = h.signing(w, r, who, cp.page)
	}
	return p, ok
}

// systemNewPage asks for the 2FA code that connects a system.
func (h *Handler) systemNewPage(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	if p, ok := h.systemPageOf(w, r, who, r.URL.Query().Get("system"), pathSystemNew, "portal.systems.new.title"); ok {
		h.render.Render(w, p.Sign.status(), "system_new", p)
	}
}

// systemNew makes the code of a connection. It is in this answer only: no
// address shows it again.
func (h *Handler) systemNew(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	p, ok := h.systemPageOf(w, r, who, r.PostForm.Get("system"), pathSystemNew, "portal.systems.new.title")
	if !ok {
		return
	}
	if p.Sign.Trouble != "" {
		h.render.Render(w, p.Sign.status(), "system_new", p)
		return
	}
	otp := otpField(r)
	if otp == "" {
		p.Error = p.T("portal.change.failed.code")
		h.render.Render(w, http.StatusUnauthorized, "system_new", p)
		return
	}
	code, err := h.core.PortalSystemCode(r.Context(), who, p.System.Name, otp, signed(r))
	switch {
	case err == nil:
		shown := systemShownPage{page: p.page, Name: p.System.Name, Code: code.Code, Until: code.Expires.Local().Format("15:04"), Decides: p.Decides}
		shown.setTitle(shown.T("portal.systems.shown.title", "name", p.System.Name))
		h.render.Render(w, http.StatusOK, "system_shown", shown)
	case errors.Is(err, core.ErrCode):
		p.Error = p.T("portal.change.failed.code")
		h.render.Render(w, http.StatusUnauthorized, "system_new", p)
	case errors.Is(err, core.ErrNoTOTP):
		// The 2FA was reset meanwhile: the account screen says what to do.
		web.Redirect(w, pathHome)
	case p.refusedSign(&p.Sign, err):
		h.render.Render(w, http.StatusForbidden, "system_new", p)
	default:
		h.refused(w, r, err)
	}
}

// systemRemovePage asks to confirm the end of a connection.
func (h *Handler) systemRemovePage(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	if p, ok := h.systemPageOf(w, r, who, r.URL.Query().Get("system"), pathSystemRemove, "portal.systems.remove.title"); ok {
		h.render.Render(w, http.StatusOK, "system_remove", p)
	}
}

// systemRemove ends a connection. One that ended meanwhile is as good.
func (h *Handler) systemRemove(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	p, ok := h.systemPageOf(w, r, who, r.PostForm.Get("system"), pathSystemRemove, "portal.systems.remove.title")
	if !ok {
		return
	}
	if err := h.core.PortalSystemDisconnect(r.Context(), who, p.System.Name); err != nil && !errors.Is(err, core.ErrNotFound) {
		h.refused(w, r, err)
		return
	}
	web.Redirect(w, pathHome+"?notice=system_removed")
}
