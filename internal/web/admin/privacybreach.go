package admin

// This file: the journal of data breaches (SPEC §27.10) and the
// compliance page with the export of the register of processing (SPEC
// §27.7, §27.8) in the console.

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// Paths of the journal of data breaches and of the compliance page.
const (
	pathBreaches     = "/privacy/breaches"
	pathBreachNew    = "/privacy/breaches/new"
	pathBreach       = "/privacy/breaches/breach"
	pathBreachSave   = "/privacy/breaches/save"
	pathBreachClose  = "/privacy/breaches/close"
	pathCompliance   = "/privacy/compliance"
	pathBackupMark   = "/privacy/compliance/backup"
	pathRegisterFile = "/privacy/compliance/register"
)

// foundLayout is the value of the field of the time of learning.
const foundLayout = "2006-01-02T15:04"

// breachTitleLen bounds the title of a breach in the list and above its
// page, in characters.
const breachTitleLen = 120

// breachRow is one breach of the list.
type breachRow struct {
	What   string
	When   string
	ISO    string
	People string
	State  ui.Chip
	Href   string
	Label  string
}

// breachesPage is the data of the list of breaches.
type breachesPage struct {
	*panelPage
	Sections []navItem
	Rows     []breachRow
}

// breachFields are the values and the messages of the form of a breach.
type breachFields struct {
	What, Found, Data, Whose, People, Effects, Measures, Why string
	Authority, Subjects                                      []optionView
	MaxText, MaxLine, MaxPeople                              int
	WhatError, FoundError, DataError, WhoseError             string
	PeopleError, EffectsError, MeasuresError, WhyError       string
}

// countdown is the banner of the 72-hour countdown of an open breach.
type countdown struct {
	Title string
	Text  string
	// Ended marks a countdown that is over.
	Ended bool
}

// breachPage is the data of the page of one breach and of a new one.
type breachPage struct {
	*panelPage
	Crumbs  []crumb
	Heading string
	// ID is empty for a new breach.
	ID        string
	Countdown *countdown
	// ClosedTitle and Summary describe a closed breach.
	ClosedTitle string
	Summary     string
	Form        breachFields
	// Open offers the closing; SummaryText and SummaryError are its
	// field.
	Open         bool
	SummaryText  string
	SummaryError string
}

// complianceRow is one item of the compliance page.
type complianceRow struct {
	N     int
	Title string
	Note  string
	State ui.Chip
	// FixHref opens the place of the fix of an item that needs an action.
	FixHref  string
	FixLabel string
	// Mark offers the mark of the backup.
	Mark bool
}

// compliancePage is the data of the compliance page.
type compliancePage struct {
	*panelPage
	Sections  []navItem
	Rows      []complianceRow
	Exported  string
	CodeError string
}

// complianceTitles name the items of the compliance page.
var complianceTitles = map[string]string{
	core.CheckController: "compliance.item.controller", core.CheckNotice: "compliance.item.notice",
	core.CheckTerms: "compliance.item.terms", core.CheckBreached: "compliance.item.breached_list",
	core.CheckRegister: "compliance.item.register", core.CheckRequests: "compliance.item.requests",
	core.CheckBackup: "compliance.item.backup", core.CheckBreaches: "compliance.item.breaches",
	core.CheckLogs: "compliance.item.security_logs", core.CheckRecipients: "compliance.item.recipients",
	core.CheckRead: "compliance.item.notice_read",
}

// complianceFix is the place of the fix of an item that needs an action.
var complianceFix = map[string]string{
	core.CheckController: pathSettings, core.CheckNotice: pathNotice,
	core.CheckRequests: pathRequests, core.CheckBreaches: pathBreaches,
	core.CheckLogs: pathSettings, core.CheckRecipients: pathRecipients, core.CheckRead: pathNoticeUnread,
}

func (h *Handler) breachRoutes() {
	h.mux.HandleFunc("GET "+pathBreaches, h.breachList)
	h.mux.HandleFunc("GET "+pathBreachNew, h.breachNew)
	h.mux.HandleFunc("POST "+pathBreachNew, h.breachCreate)
	h.mux.HandleFunc("GET "+pathBreach, h.breachOne)
	h.mux.HandleFunc("POST "+pathBreachSave, h.breachSave)
	h.mux.HandleFunc("POST "+pathBreachClose, h.breachClose)
	h.mux.HandleFunc("GET "+pathRecipients, h.recipientsView)
	h.mux.HandleFunc("GET "+pathCompliance, h.complianceView)
	h.mux.HandleFunc("POST "+pathBackupMark, h.backupMark)
	h.mux.HandleFunc("POST "+pathRegisterFile, h.registerFile)
}

// breachHref is the address of the page of a breach.
func breachHref(id string) string { return pathBreach + "?" + url.Values{"id": {id}}.Encode() }

// breachTitle is the first sentence of what happened, without its full
// stop, at most breachTitleLen characters.
func breachTitle(what string) string {
	s, _, _ := strings.Cut(strings.TrimSpace(what), "\n")
	if i := strings.Index(s, ". "); i > 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if r := []rune(s); len(r) > breachTitleLen {
		return string(r[:breachTitleLen-1]) + "…"
	}
	return s
}

// sections lists the tabs of the personal data section with current
// marked.
func (p *panelPage) sections(current string) []navItem {
	out := make([]navItem, 0, len(privacySections))
	for _, s := range privacySections {
		out = append(out, navItem{Href: s.href, Label: p.T(s.key), Current: s.href == current})
	}
	return out
}

// breachChip is the state of a breach.
func (p *panelPage) breachChip(b *core.Breach) ui.Chip {
	if !b.Open() {
		return ui.Chip{Kind: "ok", Text: p.T("breach.state.closed")}
	}
	left := b.Ends().Sub(p.Now)
	switch {
	case left <= 0:
		return ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("breach.state.ended")}
	case left < time.Hour:
		return ui.Chip{Kind: "warn", Icon: "clock", Text: p.T("breach.state.last_hour")}
	}
	return ui.Chip{Kind: "warn", Icon: "clock", Text: p.T("breach.state.open", "n", int(left/time.Hour))}
}

func (h *Handler) breachList(w http.ResponseWriter, r *http.Request) {
	p, ok := h.requestsPanel(w, r, "privacy.title")
	if !ok {
		return
	}
	list, err := h.core.AdminBreaches(r.Context(), p.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	page := breachesPage{panelPage: p, Sections: p.sections(pathBreaches)}
	cat := p.Catalog()
	for i := range list.Items {
		b := &list.Items[i]
		row := breachRow{What: breachTitle(b.What), ISO: ui.ISO(b.Found), People: p.Num(b.People), State: p.breachChip(b), Href: breachHref(b.ID)}
		row.When = p.T("time.day_time", "day", cat.DayYear(b.Found), "time", cat.Clock(b.Found))
		row.Label = p.T("breach.open_label", "date", cat.DayYear(b.Found))
		page.Rows = append(page.Rows, row)
	}
	h.render.Render(w, http.StatusOK, "breaches", page)
}

// decisionOptions are the choices of a decision on notifying.
func (p *panelPage) decisionOptions(current string) []optionView {
	out := make([]optionView, 0, len(core.NotifyDecisions))
	for _, d := range core.NotifyDecisions {
		out = append(out, optionView{Value: d, Label: p.T("breach.decision." + d), Checked: d == current})
	}
	return out
}

// breachFieldsOf fills the form with the facts of a breach.
func (p *panelPage) breachFieldsOf(f *core.BreachFacts) breachFields {
	out := breachFields{What: f.What, Data: f.Data, Whose: f.Whose, People: strconv.Itoa(f.People), Effects: f.Effects,
		Measures: f.Measures, Why: f.Why, MaxText: core.BreachTextMaxLen, MaxLine: core.BreachLineMaxLen, MaxPeople: core.BreachPeopleMax,
		Authority: p.decisionOptions(f.Authority), Subjects: p.decisionOptions(f.Subjects)}
	if !f.Found.IsZero() {
		out.Found = f.Found.Local().Format(foundLayout)
	}
	return out
}

func (h *Handler) breachNew(w http.ResponseWriter, r *http.Request) {
	p, ok := h.requestsPanel(w, r, "privacy.title")
	if !ok {
		return
	}
	facts := core.BreachFacts{Found: p.Now, Authority: core.NotifyUndecided, Subjects: core.NotifyUndecided}
	form := p.breachFieldsOf(&facts)
	form.People = ""
	h.newBreachPage(w, p, http.StatusOK, form)
}

// newBreachPage writes the form of a new breach.
func (h *Handler) newBreachPage(w http.ResponseWriter, p *panelPage, status int, form breachFields) {
	page := breachPage{panelPage: p, Heading: p.T("breach.new.title"), Form: form}
	page.Title = page.Heading + " · " + p.T("brand.name")
	page.Crumbs = []crumb{{Href: pathPrivacy, Text: p.T("privacy.title")}, {Href: pathBreaches, Text: p.T("privacy.section.breaches")},
		{Text: p.T("breach.new.crumb")}}
	h.render.Render(w, status, "breach", page)
}

// breachForm reads the form of a breach: the facts and the form to show
// again, with ok false when a field is wrong. A decision outside the
// choices is a forged form: bad is true.
func (p *panelPage) breachForm(r *http.Request) (facts core.BreachFacts, form breachFields, ok, bad bool) {
	form = breachFields{What: requestText(r, "what"), Found: field(r, "found"), Data: field(r, "data"), Whose: field(r, "whose"),
		People: field(r, "people"), Effects: requestText(r, "effects"), Measures: requestText(r, "measures"), Why: requestText(r, "why"),
		MaxText: core.BreachTextMaxLen, MaxLine: core.BreachLineMaxLen, MaxPeople: core.BreachPeopleMax}
	auth, subj := r.PostForm.Get("authority"), r.PostForm.Get("subjects")
	if !knownDecision(auth) || !knownDecision(subj) {
		return facts, form, false, true
	}
	form.Authority, form.Subjects = p.decisionOptions(auth), p.decisionOptions(subj)
	facts = core.BreachFacts{What: form.What, Data: form.Data, Whose: form.Whose, Effects: form.Effects, Measures: form.Measures,
		Why: form.Why, Authority: auth, Subjects: subj}
	textErr := func(s string, required bool) string {
		switch {
		case required && s == "":
			return p.T("breach.error.what")
		case !requestTextOK(s, core.BreachTextMaxLen):
			return p.T("breach.error.text", "n", p.Num(core.BreachTextMaxLen))
		}
		return ""
	}
	lineErr := func(s string) string {
		if !lineOK(s, core.BreachLineMaxLen) {
			return p.T("breach.error.line", "n", p.Num(core.BreachLineMaxLen))
		}
		return ""
	}
	form.WhatError, form.EffectsError, form.MeasuresError, form.WhyError = textErr(form.What, true), textErr(form.Effects, false),
		textErr(form.Measures, false), textErr(form.Why, false)
	form.DataError, form.WhoseError = lineErr(form.Data), lineErr(form.Whose)
	if t, err := time.ParseInLocation(foundLayout, form.Found, time.Local); err != nil || t.After(p.Now.Add(time.Minute)) {
		form.FoundError = p.T("breach.error.found")
	} else {
		facts.Found = t
	}
	if n, err := strconv.Atoi(form.People); err != nil || n < 0 || n > core.BreachPeopleMax {
		form.PeopleError = p.T("breach.error.people", "n", p.Num(core.BreachPeopleMax))
	} else {
		facts.People = n
	}
	ok = form.WhatError == "" && form.FoundError == "" && form.DataError == "" && form.WhoseError == "" && form.PeopleError == "" &&
		form.EffectsError == "" && form.MeasuresError == "" && form.WhyError == ""
	return facts, form, ok, false
}

// knownDecision reports whether d is a decision on notifying.
func knownDecision(d string) bool {
	return d == core.NotifyUndecided || d == core.NotifyDone || d == core.NotifyNot
}

// lineOK checks a category as the core does: one line of at most limit
// characters without control characters.
func lineOK(s string, limit int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > limit {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

func (h *Handler) breachCreate(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	facts, form, ok, bad := p.breachForm(r)
	switch {
	case bad:
		h.Fail(w, r, http.StatusBadRequest)
		return
	case !ok:
		h.newBreachPage(w, p, http.StatusUnprocessableEntity, form)
		return
	}
	b, err := h.core.AdminBreachCreate(r.Context(), p.who, facts)
	switch {
	case err == nil:
		web.Redirect(w, withNotice(breachHref(b.ID), "breach-recorded"))
	case errors.Is(err, core.ErrInvalid):
		// The clock of the core is behind the panel: the time of learning
		// is later than its now.
		form.FoundError = p.T("breach.error.found")
		h.newBreachPage(w, p, http.StatusUnprocessableEntity, form)
	default:
		h.refused(w, r, err)
	}
}

func (h *Handler) breachOne(w http.ResponseWriter, r *http.Request) {
	p, ok := h.requestsPanel(w, r, "privacy.title")
	if !ok {
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" || !idOK(id) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.breachPage(w, r, p, id, http.StatusOK, func(*breachPage) {})
}

// breachPage writes the page of a breach as the core has it; change adds
// the values and the messages of a refused form.
func (h *Handler) breachPage(w http.ResponseWriter, r *http.Request, base *panelPage, id string, status int, change func(*breachPage)) {
	b, err := h.core.AdminBreach(r.Context(), base.who, id)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	cat := base.Catalog()
	p := breachPage{panelPage: base, ID: b.ID, Heading: breachTitle(b.What), Form: base.breachFieldsOf(&b.BreachFacts), Open: b.Open()}
	p.Title = p.Heading + " · " + p.T("brand.name")
	p.Crumbs = []crumb{{Href: pathPrivacy, Text: p.T("privacy.title")}, {Href: pathBreaches, Text: p.T("privacy.section.breaches")},
		{Text: cat.DayYear(b.Found)}}
	ends := b.Ends()
	switch {
	case !b.Open():
		p.ClosedTitle, p.Summary = p.T("breach.closed.title", "date", cat.DayYear(*b.Closed)), b.Summary
	case ends.After(p.Now):
		left := ends.Sub(p.Now)
		title := p.T("breach.countdown.title", "n", int(left/time.Hour))
		if left < time.Hour {
			title = p.T("breach.countdown.last_hour")
		}
		p.Countdown = &countdown{Title: title, Text: p.T("breach.countdown.text", "date", cat.DayYear(ends), "time", cat.Clock(ends))}
	default:
		p.Countdown = &countdown{Title: p.T("breach.countdown.ended_title"), Ended: true,
			Text: p.T("breach.countdown.ended_text", "date", cat.DayYear(ends), "time", cat.Clock(ends))}
	}
	change(&p)
	h.render.Render(w, status, "breach", p)
}

// breachID reads the id of a breach of a form; a missing or malformed one
// is a forged form.
func (h *Handler) breachID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PostForm.Get("id")
	if id == "" || !idOK(id) {
		h.Fail(w, r, http.StatusBadRequest)
		return "", false
	}
	return id, true
}

func (h *Handler) breachSave(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	id, ok := h.breachID(w, r)
	if !ok {
		return
	}
	facts, form, ok, bad := p.breachForm(r)
	switch {
	case bad:
		h.Fail(w, r, http.StatusBadRequest)
		return
	case !ok:
		h.breachPage(w, r, p, id, http.StatusUnprocessableEntity, func(bp *breachPage) { bp.Form = form })
		return
	}
	_, err := h.core.AdminBreachUpdate(r.Context(), p.who, id, facts)
	switch {
	case err == nil:
		web.Redirect(w, withNotice(breachHref(id), "breach-saved"))
	case errors.Is(err, core.ErrInvalid):
		form.FoundError = p.T("breach.error.found")
		h.breachPage(w, r, p, id, http.StatusUnprocessableEntity, func(bp *breachPage) { bp.Form = form })
	default:
		h.refused(w, r, err)
	}
}

func (h *Handler) breachClose(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	id, ok := h.breachID(w, r)
	if !ok {
		return
	}
	summary := requestText(r, "summary")
	again := func(msg string) {
		h.breachPage(w, r, p, id, http.StatusUnprocessableEntity, func(bp *breachPage) {
			bp.SummaryText, bp.SummaryError = summary, msg
		})
	}
	switch {
	case summary == "":
		again(p.T("breach.error.summary"))
		return
	case !requestTextOK(summary, core.BreachTextMaxLen):
		again(p.T("breach.error.text", "n", p.Num(core.BreachTextMaxLen)))
		return
	}
	_, err := h.core.AdminBreachClose(r.Context(), p.who, id, summary)
	switch {
	case err == nil:
		web.Redirect(w, withNotice(breachHref(id), "breach-closed"))
	case errors.Is(err, core.ErrBreachClosed):
		web.Redirect(w, withNotice(breachHref(id), "changed"))
	case errors.Is(err, core.ErrInvalid):
		again(p.T("breach.error.summary"))
	default:
		h.refused(w, r, err)
	}
}

func (h *Handler) complianceView(w http.ResponseWriter, r *http.Request) {
	p, ok := h.requestsPanel(w, r, "privacy.title")
	if !ok {
		return
	}
	h.compliancePage(w, r, p, http.StatusOK, "")
}

// compliancePage writes the compliance page; codeError is the message of
// a refused export of the register.
func (h *Handler) compliancePage(w http.ResponseWriter, r *http.Request, base *panelPage, status int, codeError string) {
	v, err := h.core.AdminCompliance(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := compliancePage{panelPage: base, Sections: base.sections(pathCompliance), CodeError: codeError}
	p.Exported = p.T("compliance.register.never")
	for i := range v.Items {
		it := &v.Items[i]
		key, known := complianceTitles[it.ID]
		if !known {
			continue
		}
		row := complianceRow{N: len(p.Rows) + 1, Title: p.T(key), Note: p.complianceNote(it), State: p.complianceChip(it.State)}
		if href, ok := complianceFix[it.ID]; ok && it.State == core.StateAction {
			if it.ID == core.CheckLogs && !slices.Contains(it.Reasons, "short_term") {
				href = editHref("events.syslog.enabled")
			}
			row.FixHref, row.FixLabel = href, p.T("compliance.fix_label", "item", row.Title)
		}
		row.Mark = it.ID == core.CheckBackup && it.Marked == nil && !it.Scheduled
		if it.ID == core.CheckRegister && it.Exported != nil {
			p.Exported = p.T("compliance.register.last", "date", p.Catalog().DayYear(*it.Exported))
		}
		p.Rows = append(p.Rows, row)
	}
	h.render.Render(w, status, "compliance", p)
}

// complianceChip is the state of an item.
func (p *panelPage) complianceChip(state string) ui.Chip {
	switch state {
	case core.StateDone:
		return ui.Chip{Kind: "ok", Text: p.T("compliance.state.done")}
	case core.StateAction:
		return ui.Chip{Kind: "warn", Text: p.T("compliance.state.action")}
	}
	return ui.Chip{Text: p.T("compliance.state.unmarked")}
}

// backupNote explains the item of the backup: the scheduled copies, or
// the mark of the administrator.
func (p *panelPage) backupNote(it *core.ComplianceItem) string {
	cat := p.Catalog()
	if it.Scheduled {
		stale := it.State == core.StateAction
		switch {
		case it.LastBackup == nil && stale:
			return p.T("compliance.note.scheduled_failing")
		case it.LastBackup == nil:
			return p.T("compliance.note.scheduled_none")
		case stale:
			return p.T("compliance.note.scheduled_stale", "date", cat.DayYear(*it.LastBackup))
		}
		return p.T("compliance.note.scheduled", "date", cat.DayYear(*it.LastBackup))
	}
	if it.Marked != nil {
		return p.T("compliance.note.marked", "date", cat.DayYear(it.Marked.At), "by", it.Marked.By)
	}
	return p.T("compliance.note.unmarked")
}

// noticeNote says why the notice needs a new version.
func (p *panelPage) noticeNote(it *core.ComplianceItem) string {
	switch {
	case it.State == core.StateDone:
		return ""
	case !it.Published:
		return p.T("compliance.note.unpublished")
	}
	reasons := make([]string, 0, len(it.Reasons))
	for _, rs := range it.Reasons {
		reasons = append(reasons, p.T("privacy.reason."+rs))
	}
	return strings.TrimSpace(strings.Join(reasons, " ") + " " + p.T("compliance.note.stale"))
}

// complianceNote explains an item in one line; empty when nothing to add.
func (p *panelPage) complianceNote(it *core.ComplianceItem) string {
	cat := p.Catalog()
	switch it.ID {
	case core.CheckController:
		if len(it.Missing) > 0 {
			return p.T("compliance.note.missing", "names", p.missingNames(it.Missing))
		}
	case core.CheckNotice:
		return p.noticeNote(it)
	case core.CheckBreached:
		if it.State != core.StateDone {
			return p.T("compliance.note.breached_off")
		}
	case core.CheckRegister:
		if it.Exported != nil {
			return p.T("compliance.register.last", "date", cat.DayYear(*it.Exported))
		}
		return p.T("compliance.register.never")
	case core.CheckRequests:
		notes := make([]string, 0, len(it.Requests))
		for _, c := range it.Requests {
			notes = append(notes, p.termNote(c))
		}
		return strings.Join(notes, " ")
	case core.CheckBackup:
		return p.backupNote(it)
	case core.CheckBreaches:
		if it.Overdue > 0 {
			return p.N("compliance.note.overdue", it.Overdue)
		}
	case core.CheckRecipients:
		if it.Closed > 0 {
			return p.N("compliance.note.closed", it.Closed)
		}
	case core.CheckRead:
		return p.readNote(it)
	case core.CheckLogs:
		notes := make([]string, 0, len(it.Reasons))
		for _, rs := range it.Reasons {
			notes = append(notes, p.T("compliance.logs."+rs))
		}
		return strings.Join(notes, " ")
	}
	return ""
}

// termNote says how many requests have a term that runs out and when.
func (p *panelPage) termNote(c core.TermCount) string {
	verb := "consider"
	if c.Term == core.TermFulfil {
		verb = "fulfill"
	}
	day, ok := termDay(c.Date)
	if !ok {
		return ""
	}
	date := p.Catalog().DayYear(day)
	switch n := daysUntil(day, p.Now); {
	case c.Late || n < 0:
		return p.N("compliance.term."+verb+"_late", c.Count, "date", date)
	case n == 0:
		return p.N("compliance.term."+verb+"_today", c.Count)
	case n == 1:
		date = p.T("compliance.tomorrow")
	}
	return p.N("compliance.term."+verb, c.Count, "date", date)
}

func (h *Handler) backupMark(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	if _, err := h.core.AdminMarkBackup(r.Context(), p.who); err != nil {
		h.refused(w, r, err)
		return
	}
	web.Redirect(w, withNotice(pathCompliance, "backup-marked"))
}

func (h *Handler) registerFile(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	code, codeOK := codeField(r)
	if !codeOK || code == "" {
		h.compliancePage(w, r, p, http.StatusForbidden, p.T("dir.code.refused"))
		return
	}
	data, err := h.core.AdminRegister(r.Context(), p.who, p.Lang, code)
	switch {
	case err == nil:
	case errors.Is(err, core.ErrCode):
		h.compliancePage(w, r, p, http.StatusForbidden, p.T("dir.code.refused"))
		return
	default:
		h.refused(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+core.RegisterFileName(p.Lang)+`"`)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data) //nolint:errcheck,gosec // Markdown as an attachment under a sandbox policy with nosniff, not a page; the client went away
}

// readNote says who has not read the notice in force.
func (p *panelPage) readNote(it *core.ComplianceItem) string {
	switch {
	case !it.Published:
		return p.T("compliance.note.unpublished")
	case it.Unread > 0:
		return p.N("compliance.note.unread", it.Unread)
	}
	return ""
}
