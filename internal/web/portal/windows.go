package portal

// This file: sign-in the person opens ahead (approve_mode = "ahead", SPEC
// §36.5) on the page «Sign-in requests»: a button for each such
// application, and the sign-ins of the last day with «This was not me».

import (
	"net/http"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

const (
	// pathWindow opens and closes sign-in to an application, pathNotMe
	// tells that a listed sign-in was not of the person.
	pathWindow = "/approve/window"
	pathNotMe  = "/approve/not-me"
	// maxAppName bounds the name of an application in a form.
	maxAppName = 256
)

// Notices after an action of this file.
const (
	noticeOpened = "opened"
	noticeClosed = "closed"
	noticeAlarm  = "alarm"
)

// windowView is an application the person opens sign-in to ahead.
type windowView struct {
	App, Title, State string
	Open              bool
	// Digest is what the browser signs; Text and Label name the button,
	// empty when the browser cannot sign or sign-in opens elsewhere, and
	// Where says where then.
	Digest, Text, Label, Where string
}

// signInView is a listed sign-in.
type signInView struct {
	ID, Title, Address string
	// State is «Signed in» or «There was an attempt to sign in».
	State        ui.Chip
	When, ISO    string
	Count        string
	Digest       string
	Label, Alarm string
}

// windowViews puts the applications and the sign-ins on the page.
func (p *approvalsPage) windowViews(list *core.PortalApprovals, buttons bool) {
	cat := p.Catalog()
	for i := range list.Windows {
		w := &list.Windows[i]
		v := windowView{App: w.App, Title: w.Title, Open: w.OpenUntil != nil}
		span := p.span(time.Duration(w.OpenForS) * time.Second)
		v.State = p.T("portal.approvals.ahead.shut", "time", span)
		text, label := "portal.approvals.ahead.open", "portal.approvals.ahead.open_label"
		v.Digest = "open:" + w.App
		if v.Open {
			v.State = p.T("portal.approvals.ahead.until", "time", w.OpenUntil.Local().Format("15:04:05"))
			text, label = "portal.approvals.ahead.close", "portal.approvals.ahead.close_label"
			v.Digest = "close:" + w.App
		}
		switch {
		case w.Elsewhere && !v.Open:
			v.Where = p.elsewhere("portal.approvals.ahead.elsewhere", w.Systems)
		case buttons:
			v.Text, v.Label = p.T(text), p.T(label, "name", w.Title)
		}
		p.Windows = append(p.Windows, v)
	}
	for i := range list.SignIns {
		e := &list.SignIns[i]
		v := signInView{ID: e.ID, Title: e.Title, Address: e.ClientIP, When: cat.DayTime(e.At, p.Now), ISO: e.At.UTC().Format(time.RFC3339),
			State: ui.Chip{Kind: "ok", Text: p.T("portal.approvals.ahead.used")}}
		if e.Refused {
			v.State = ui.Chip{Kind: "warn", Text: p.T("portal.approvals.ahead.attempt")}
		}
		if e.Count > 1 {
			v.Count = p.N("portal.approvals.ahead.count", e.Count)
		}
		if buttons {
			v.Digest = core.AnswerNotMe + ":" + e.ID
			v.Alarm, v.Label = p.T("portal.approvals.alarm"), p.T("portal.approvals.alarm_label", "name", e.Title)
		}
		p.SignIns = append(p.SignIns, v)
	}
}

// span writes for how long sign-in opens, to the second.
func (p *page) span(d time.Duration) string {
	if d%time.Minute != 0 {
		return p.N("time.span.seconds", int(d/time.Second))
	}
	return p.Catalog().Span(d)
}

// window opens or closes sign-in to an application.
func (h *Handler) window(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	app, set := field(r, "app", maxAppName), field(r, "set", len(noticeClosed))
	if app == "" || set != noticeOpened && set != noticeClosed {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	h.acted(w, r, who, set, h.core.PortalWindowSet(r.Context(), who, app, set == noticeOpened, signed(r)))
}

// disown passes «This was not me» about a listed sign-in on.
func (h *Handler) disown(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	id := field(r, "id", approvalID)
	if len(id) != approvalID {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	h.acted(w, r, who, noticeAlarm, h.core.PortalDisown(r.Context(), who, id, signed(r)))
}
