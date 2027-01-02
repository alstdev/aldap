package admin

// This file: the planned deletion in the console (SPEC §27.5): the steps
// of the next 7 days, the form to postpone a step and the confirmation of
// a held pass with a 2FA code.

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// Paths of the planned deletion.
const (
	pathPlanned         = "/privacy/planned"
	pathPlannedPostpone = "/privacy/planned/postpone"
	pathPlannedHeld     = "/privacy/planned/held"
	pathPlannedConfirm  = "/privacy/planned/held/confirm"
)

// daysInYear turns a term of whole years into years for the reason.
const daysInYear = 365

// plannedRow is one step of the planned deletion.
type plannedRow struct {
	When string
	ISO  string
	// State says why a step that is due has not run: it is held, or the
	// pass could not run it. It says too that a step waits, due or not.
	State   string
	Name    string
	Account string
	What    string
	Why     string
	// Postponed describes a postponement.
	Postponed string
	Href      string
	Label     string
}

// heldBanner announces a held pass on the list.
type heldBanner struct {
	Title string
	Text  string
}

// postponeForm is the form to postpone a step.
type postponeForm struct {
	ID       string
	Title    string
	Days     string
	Max      int
	DaysHint string
	Reason   string
	// MaxReason bounds the reason, in characters.
	MaxReason   int
	DaysError   string
	ReasonError string
}

// plannedPage is the data of the list of the planned deletion.
type plannedPage struct {
	*panelPage
	Sections []navItem
	Held     *heldBanner
	Rows     []plannedRow
	Form     *postponeForm
}

// heldPage is the data of the confirmation of a held pass.
type heldPage struct {
	*panelPage
	Crumbs    []crumb
	Heading   string
	Text      string
	Rows      []plannedRow
	Token     string
	Submit    string
	CodeError string
}

func (h *Handler) plannedRoutes() {
	h.mux.HandleFunc("GET "+pathPlanned, h.plannedList)
	h.mux.HandleFunc("POST "+pathPlannedPostpone, h.plannedPostpone)
	h.mux.HandleFunc("GET "+pathPlannedHeld, h.plannedHeld)
	h.mux.HandleFunc("POST "+pathPlannedConfirm, h.plannedConfirm)
}

// postponeHref is the address of the form to postpone the step of id.
func postponeHref(id string) string {
	return pathPlanned + "?" + url.Values{"postpone": {id}}.Encode() + "#pp-h"
}

// plannedName names the person of a step: the display name, else the
// account.
func plannedName(s *core.Planned) string {
	if s.Name != "" {
		return s.Name
	}
	return s.Account
}

// plannedRow describes a step; held marks a step of a held pass.
func (p *panelPage) plannedRow(s *core.Planned, held bool) plannedRow {
	cat := p.Catalog()
	row := plannedRow{ISO: ui.ISO(s.At), Name: plannedName(s), Account: s.Account, Href: postponeHref(s.ID)}
	row.When = p.T("time.day_time", "day", cat.DayYear(s.At), "time", cat.Clock(s.At))
	switch {
	case s.Waits:
		row.State = p.T("planned.waits")
	case s.At.After(p.Now):
	case held:
		row.State = p.T("planned.held_row")
	default:
		row.State = p.T("planned.not_run")
	}
	row.What = p.T("planned.step." + s.Step)
	row.Why = p.plannedWhy(s)
	if s.Postponed != nil {
		row.Postponed = p.T("planned.postponed", "date", cat.DayYear(s.Postponed.Until), "reason", s.Postponed.Reason)
	}
	row.Label = p.T("planned.postpone_label", "name", row.Name)
	return row
}

// plannedWhy says why a step is planned: when the access was closed or
// the user marked, and the term the step follows.
func (p *panelPage) plannedWhy(s *core.Planned) string {
	date := p.Catalog().DayYear(s.Since)
	switch {
	case s.Rule == core.RuleGrace && s.Cause == core.CauseMarked:
		return p.N("planned.why.marked_grace", s.Days, "date", date)
	case s.Rule == core.RuleGrace:
		return p.N("planned.why.access_grace", s.Days, "date", date)
	case s.Days > 0 && s.Days%daysInYear == 0:
		return p.N("planned.why.access_years", s.Days/daysInYear, "date", date)
	default:
		return p.N("planned.why.access_days", s.Days, "date", date)
	}
}

// heldIDs lists the steps of a held pass.
func heldIDs(v *core.PlannedView) map[string]bool {
	out := map[string]bool{}
	if v.Held != nil {
		for _, s := range v.Held.Items {
			out[s.ID] = true
		}
	}
	return out
}

func (h *Handler) plannedList(w http.ResponseWriter, r *http.Request) {
	p, ok := h.requestsPanel(w, r, "privacy.title")
	if !ok {
		return
	}
	id := r.URL.Query().Get("postpone")
	if id != "" && !idOK(id) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.plannedPage(w, r, p, id, http.StatusOK, func(*postponeForm) {})
}

// plannedPage writes the list; id opens the form to postpone its step,
// and change adds the values and the messages of a refused form.
func (h *Handler) plannedPage(w http.ResponseWriter, r *http.Request, base *panelPage, id string, status int, change func(*postponeForm)) {
	v, err := h.core.AdminPlanned(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := plannedPage{panelPage: base}
	for _, s := range privacySections {
		p.Sections = append(p.Sections, navItem{Href: s.href, Label: p.T(s.key), Current: s.href == pathPlanned})
	}
	if v.Held != nil {
		p.Held = &heldBanner{Title: p.N("planned.held.title", v.Held.Count), Text: p.N("planned.held_text", v.MassGuard)}
	}
	held := heldIDs(&v)
	for i := range v.Items {
		s := &v.Items[i]
		p.Rows = append(p.Rows, p.plannedRow(s, held[s.ID]))
		if s.ID == id {
			p.Form = &postponeForm{ID: id, Title: p.T("planned.form.title", "name", plannedName(s)), Days: strconv.Itoa(v.PostponeMax),
				Max: v.PostponeMax, DaysHint: p.T("planned.form.days_hint", "n", v.PostponeMax), MaxReason: core.PostponeReasonMaxLen}
		}
	}
	if id != "" && p.Form == nil {
		// The step ran, was postponed past the list or the access came
		// back: the list shows what is planned now.
		p.Notice = p.T("done.changed")
	}
	if p.Form != nil {
		change(p.Form)
	}
	h.render.Render(w, status, "planned", p)
}

func (h *Handler) plannedPostpone(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	id := r.PostForm.Get("id")
	if id == "" || !idOK(id) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	rawDays, reason := strings.TrimSpace(r.PostForm.Get("days")), requestText(r, "reason")
	days, err := strconv.Atoi(rawDays)
	daysBad := err != nil || days < 1
	reasonBad := reason == "" || !requestTextOK(reason, core.PostponeReasonMaxLen)
	if !daysBad && !reasonBad {
		_, err := h.core.AdminPostpone(r.Context(), p.who, id, days, reason)
		switch {
		case err == nil:
			web.Redirect(w, withNotice(pathPlanned, "postponed"))
			return
		case errors.Is(err, core.ErrNotFound):
			web.Redirect(w, withNotice(pathPlanned, "changed"))
			return
		case errors.Is(err, core.ErrInvalid):
			// More days than privacy.postpone_max_days: the form names
			// the bound.
			daysBad = true
		default:
			h.refused(w, r, err)
			return
		}
	}
	h.plannedPage(w, r, p, id, http.StatusUnprocessableEntity, func(f *postponeForm) {
		f.Days, f.Reason = rawDays, reason
		if daysBad {
			f.DaysError = p.T("planned.form.days_error", "n", f.Max)
		}
		if reasonBad {
			f.ReasonError = p.T("planned.form.reason_error", "n", core.PostponeReasonMaxLen)
		}
	})
}

func (h *Handler) plannedHeld(w http.ResponseWriter, r *http.Request) {
	p, ok := h.requestsPanel(w, r, "privacy.title")
	if !ok {
		return
	}
	h.heldPage(w, r, p, http.StatusOK, "")
}

// heldPage writes the confirmation of a held pass; without one the list
// says that the state changed.
func (h *Handler) heldPage(w http.ResponseWriter, r *http.Request, base *panelPage, status int, codeError string) {
	v, err := h.core.AdminPlanned(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	if v.Held == nil {
		web.Redirect(w, withNotice(pathPlanned, "changed"))
		return
	}
	p := heldPage{panelPage: base, Token: v.Held.Token, CodeError: codeError}
	p.Heading = p.N("planned.held.title", v.Held.Count)
	p.Title = p.Heading + " · " + p.T("brand.name")
	p.Crumbs = []crumb{{Href: pathPrivacy, Text: p.T("privacy.title")}, {Href: pathPlanned, Text: p.T("privacy.section.planned")},
		{Text: p.T("planned.held.crumb")}}
	cat := p.Catalog()
	at := p.T("time.day_time", "day", cat.DayYear(v.Held.At), "time", cat.Clock(v.Held.At))
	p.Text = p.N("planned.held.text", v.MassGuard, "date", at)
	p.Submit = p.N("planned.held.submit", v.Held.Count)
	for i := range v.Held.Items {
		p.Rows = append(p.Rows, p.plannedRow(&v.Held.Items[i], true))
	}
	h.render.Render(w, status, "planned_held", p)
}

func (h *Handler) plannedConfirm(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	token := r.PostForm.Get("token")
	if token == "" || len(token) > maxIDLen {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	code, codeOK := codeField(r)
	if !codeOK || code == "" {
		h.heldPage(w, r, p, http.StatusForbidden, p.T("dir.code.refused"))
		return
	}
	res, err := h.core.AdminConfirmHeld(r.Context(), p.who, token, code)
	var refused *core.Error
	switch {
	case errors.As(err, &refused) && refused.Code == "copies_stale":
		web.Redirect(w, withNotice(pathPlanned, "copies-stale"))
	case err == nil && res.Skipped > 0:
		web.Redirect(w, withNotice(pathPlanned, "deletion-partial"))
	case err == nil:
		web.Redirect(w, withNotice(pathPlanned, "deletion-done"))
	case errors.Is(err, core.ErrCode):
		h.heldPage(w, r, p, http.StatusForbidden, p.T("dir.code.refused"))
	case errors.Is(err, core.ErrConflict):
		web.Redirect(w, withNotice(pathPlanned, "changed"))
	default:
		h.refused(w, r, err)
	}
}
