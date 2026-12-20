package admin

// This file: the permission of the server of the console session (SPEC
// §33.3, §33.4) and the pages of level 3. The console asks the core for
// a request with the signature of the key of the browser and shows its
// code; the administrator approves it on the server with aldapctl. The
// panel decides nothing: the core checks the permission of every call.

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Paths of the permission and of the pages of level 3.
const (
	pathPermit = "/permit"
	pathConfig = "/settings/config"
)

// permitErrors are the values of the parameter permit of the address of
// a page after a request the core did not create, with their texts.
var permitErrors = map[string]string{
	"unsigned": "permit.error.unsigned",
	"many":     "permit.error.too_many",
	"denied":   "permit.error.denied",
}

// permitView is the permission of the server the frame shows.
type permitView struct {
	// Timer counts down a permission in force; nil without one.
	Timer *timerView
	// Code is the code of a request that waits for an answer, Grouped the
	// same code in two halves to read, Command the command that approves
	// it on the server and Until when the request disappears.
	Code, Grouped, Command, Until string
	// Rejected: the server rejected the last request of the session.
	Rejected bool
	// Error says why the last request was not created.
	Error string
	// Back is the address of the page, for the form of a request.
	Back string
	// NoStore: without the store the permission opens the views only.
	NoStore bool
}

// Active reports a permission in force.
func (v *permitView) Active() bool { return v != nil && v.Timer != nil }

// Pending reports a request that waits for an answer.
func (v *permitView) Pending() bool { return v != nil && v.Code != "" && !v.Rejected }

// permitOf fills the permission of the server of the session: only a
// session of the role admin has one.
func (p *panelPage) permitOf(r *http.Request) {
	pm := p.sess.Permit
	if pm == nil {
		return
	}
	v := &permitView{Back: pathHome, NoStore: !pm.Store}
	if r.Method == http.MethodGet {
		v.Back = backOf(r.URL)
	}
	if key, ok := permitErrors[r.URL.Query().Get("permit")]; ok && r.Method == http.MethodGet {
		v.Error = p.T(key)
	}
	if pm.Active() && pm.Until != nil {
		if left := int(pm.Until.Sub(p.Now) / time.Second); left > 0 {
			before, after := around(p.T("permit.left", "time", slot))
			v.Timer = &timerView{Before: before, After: after, Left: left, Time: fmt.Sprintf("%d:%02d", left/60, left%60)}
		}
	}
	if pm.Code != "" && (pm.State == core.PermitPending || pm.State == core.PermitActive) {
		v.Code, v.Grouped = pm.Code, groupCode(pm.Code)
		v.Command = "aldapctl request approve " + pm.Code
		if pm.Expires != nil {
			v.Until = p.T("permit.pending.until", "time", p.Catalog().Clock(*pm.Expires))
		}
	}
	v.Rejected = pm.State == core.PermitRejected
	p.Permit = v
}

// groupCode splits a code into two halves to read.
func groupCode(code string) string {
	if len(code) != 8 {
		return code
	}
	return code[:4] + "-" + code[4:]
}

// permitRequest asks the core for a permission of the server for the
// session. The form carries the signature of the key of the browser over
// a challenge that names the request; the page returns to where it was.
func (h *Handler) permitRequest(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "permit.title")
	if !ok {
		return
	}
	back := localBack(r.PostForm.Get("back"))
	_, err := h.core.AdminPermitRequest(r.Context(), p.who, core.RequestSession, field(r, "challenge"), field(r, "signature"))
	switch {
	case err == nil:
		web.Redirect(w, back)
	case errors.Is(err, core.ErrUnsigned):
		web.Redirect(w, withPermit(back, "unsigned"))
	case errors.Is(err, core.ErrTooManyRequests):
		web.Redirect(w, withPermit(back, "many"))
	case errors.Is(err, core.ErrForbidden):
		web.Redirect(w, withPermit(back, "denied"))
	default:
		h.refused(w, r, err)
	}
}

// withPermit adds why a request was not created to the address of a page.
func withPermit(target, why string) string {
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + "permit=" + why
}

// configKeyView is one key of the configuration in force.
type configKeyView struct {
	Key, Value, Origin string
	// Secret shows that the key is set, never its value.
	Secret bool
	// EditHref leads to the page that changes the key; empty when the
	// console cannot. Console marks a value given in the console, which
	// can return to the value of the file.
	EditHref string
	Console  bool
}

// configGroup is the keys of one section of the configuration.
type configGroup struct {
	ID, Name string
	Keys     []configKeyView
}

// configPage is the data of the page of the configuration in force
// (level 3).
type configPage struct {
	*panelPage
	Crumbs []crumb
	// Locked: the session has no permission of the server; the page
	// shows nothing of the configuration.
	Locked           bool
	Errors, Warnings []string
	Groups           []configGroup
}

// config shows the configuration of the core in force with the origin of
// every key. Without the permission of the server the core refuses and
// the page says how to get one.
func (h *Handler) config(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "config.title")
	if !ok {
		return
	}
	if !base.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	p := configPage{panelPage: base, Crumbs: []crumb{{Href: pathSettings, Text: base.T("settings.title")}, {Text: base.T("config.title")}}}
	if key, ok := draftNotices[r.URL.Query().Get("notice")]; ok {
		p.Notice = p.T(key)
	}
	if !base.Permit.Active() {
		p.Locked = true
		h.render.Render(w, http.StatusOK, "config", p)
		return
	}
	view, err := h.core.AdminConfig(r.Context(), base.who)
	switch {
	case errors.Is(err, core.ErrPermit):
		// The permission ended between the two calls.
		p.Locked = true
		h.render.Render(w, http.StatusOK, "config", p)
		return
	case err != nil:
		h.refused(w, r, err)
		return
	}
	for _, is := range view.Errors {
		p.Errors = append(p.Errors, issueText(is))
	}
	for _, is := range view.Warnings {
		p.Warnings = append(p.Warnings, issueText(is))
	}
	for _, k := range view.Keys {
		v := configKeyView{Key: k.Key, Value: k.Value, Secret: k.Secret, Origin: p.T("apps.origin.default"), Console: k.Origin == core.OriginConsole && k.Edit == k.Key}
		if k.Edit != "" {
			v.EditHref = editHref(k.Edit)
		}
		if v.Secret {
			v.Value = ""
		}
		if key, ok := originKeys[k.Origin]; ok {
			v.Origin = p.T(key)
		}
		name, _, _ := strings.Cut(k.Key, ".")
		name, _, _ = strings.Cut(name, "[")
		if n := len(p.Groups); n == 0 || p.Groups[n-1].Name != name {
			p.Groups = append(p.Groups, configGroup{ID: fmt.Sprintf("cg-%d", n), Name: name})
		}
		g := &p.Groups[len(p.Groups)-1]
		g.Keys = append(g.Keys, v)
	}
	h.render.Render(w, http.StatusOK, "config", p)
}

// issueText is one finding of the check as aldap check prints it.
func issueText(is core.ConfigIssue) string {
	if is.Path == "" {
		return is.Msg
	}
	return is.Path + ": " + is.Msg
}
