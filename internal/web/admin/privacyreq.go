package admin

// This file: the data requests of people in the console (SPEC §27.4) and
// the section «Log of actions with personal data» of the user card (SPEC
// §27.6).

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// Paths of the data requests.
const (
	pathRequests     = "/privacy/requests"
	pathRequestNew   = "/privacy/requests/new"
	pathRequest      = "/privacy/requests/request"
	pathRequestClose = "/privacy/requests/close"
	pathCopyForm     = "/privacy/requests/copy"
	pathCopyFile     = "/privacy/requests/copy/file"
)

// copyDaysKey is the setting of the days a copy of data waits.
const copyDaysKey = "copy_available_days"

// Days before a term when the list marks it: the reminders of the core
// come 2 working days before the term to consider and 5 days before the
// term to fulfill.
const (
	considerSoon = 1
	dueSoon      = 5
)

// requestTypeKeys name the types of a request.
var requestTypeKeys = map[string]string{
	core.RequestCopy: "request.type.copy", core.RequestRectify: "request.type.rectify",
	core.RequestErase: "request.type.erase", core.RequestObject: "request.type.object",
}

// requestRow is one row of the list of requests.
type requestRow struct {
	Name    string
	Account string
	Type    string
	Source  string
	Sent    string
	// Consider and Due are the dates of the terms; a chip marks a term
	// that is near or passed.
	Consider     string
	ConsiderChip *ui.Chip
	Due          string
	DueChip      *ui.Chip
	Closed       string
	Outcome      ui.Chip
	Href         string
	Label        string
}

// requestsPage is the data of the list of requests.
type requestsPage struct {
	*panelPage
	Sections []navItem
	Filter   pillsView
	Closed   bool
	Rows     []requestRow
}

// requestPage is the data of the page of one request.
type requestPage struct {
	*panelPage
	ID     string
	Crumbs []crumb
	Type   string
	State  ui.Chip
	// Person names the person; PersonHref opens the card when the person
	// is in the copies.
	Person     string
	UserName   string
	PersonHref string
	Sent       string
	Note       string
	Consider   string
	Due        string
	Comment    string
	Open       bool
	// Copy marks a request for a copy: it is answered by a copy or
	// refused when the identity is not confirmed.
	Copy bool
	// AnswerHint, Answer and AnswerError are the field of the answer.
	AnswerHint  string
	Answer      string
	AnswerError string
	Max         int
	// ClosedAt, Outcome and Reply describe the decision.
	ClosedAt string
	Outcome  ui.Chip
	Reply    string
	// CopyHint says who receives the copy and for how long; Langs are
	// the languages of the copy; CodeError is the message of the 2FA
	// code of the form.
	CopyHint  string
	Langs     []optionView
	CodeError string
	// CopyState is the state of a formed copy; Download offers the copy
	// of a written request while it is kept.
	CopyState string
	Download  bool
}

// letterPage is the data of the form of a written request.
type letterPage struct {
	*panelPage
	Crumbs   []crumb
	User     string
	Types    []optionView
	Note     string
	Received string
	Today    string
	Comment  string
	MaxNote  int
	MaxText  int
	// MaxTextNote is MaxText as the hint writes it.
	MaxTextNote string
	// The messages of the fields.
	AccountError  string
	TypeError     string
	NoteError     string
	ReceivedError string
	CommentError  string
}

func (h *Handler) requestRoutes() {
	h.mux.HandleFunc("GET "+pathRequests, h.requestList)
	h.mux.HandleFunc("GET "+pathRequest, h.requestOne)
	h.mux.HandleFunc("GET "+pathRequestNew, h.letterForm)
	h.mux.HandleFunc("POST "+pathRequestNew, h.letterRegister)
	h.mux.HandleFunc("POST "+pathRequestClose, h.requestClose)
	h.mux.HandleFunc("POST "+pathCopyForm, h.copyForm)
	h.mux.HandleFunc("POST "+pathCopyFile, h.copyFile)
}

// requestHref is the address of the page of a request.
func requestHref(id string) string { return pathRequest + "?" + url.Values{"id": {id}}.Encode() }

// termDay reads the date of a term; ok is false for a malformed one.
func termDay(s string) (time.Time, bool) {
	t, err := time.ParseInLocation(core.DateLayout, s, time.Local)
	return t, err == nil
}

// daysUntil counts the days from today to the day of t.
func daysUntil(t, now time.Time) int {
	y, m, d := now.Local().Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, time.Local)
	return int(t.Sub(today).Round(24*time.Hour) / (24 * time.Hour))
}

// termText writes the date of a term.
func (p *panelPage) termText(s string) string {
	if t, ok := termDay(s); ok {
		return p.Catalog().DayYear(t)
	}
	return s
}

// considerChip marks the term to consider when it is today or tomorrow.
func (p *panelPage) considerChip(s string) *ui.Chip {
	t, ok := termDay(s)
	if !ok {
		return nil
	}
	switch n := daysUntil(t, p.Now); {
	case n == 0:
		return &ui.Chip{Kind: "warn", Icon: "warning", Text: p.T("request.term.today", "date", p.termText(s))}
	case n > 0 && n <= considerSoon:
		return &ui.Chip{Kind: "warn", Icon: "warning", Text: p.T("request.term.tomorrow", "date", p.termText(s))}
	}
	return nil
}

// dueChip marks the term to fulfill when it is near or passed.
func (p *panelPage) dueChip(s string) *ui.Chip {
	t, ok := termDay(s)
	if !ok {
		return nil
	}
	switch n := daysUntil(t, p.Now); {
	case n < 0:
		return &ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("request.term.passed", "date", p.termText(s))}
	case n <= dueSoon:
		return &ui.Chip{Kind: "warn", Icon: "warning", Text: p.termText(s)}
	}
	return nil
}

// outcomeChip names the decision on a request.
func (p *panelPage) outcomeChip(outcome string) ui.Chip {
	if outcome == core.OutcomeDone {
		return ui.Chip{Kind: "ok", Text: p.T("request.outcome.done")}
	}
	return ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("request.outcome.refused")}
}

// requestTitle names the type of a request.
func (p *panelPage) requestTitle(typ string) string {
	if key, ok := requestTypeKeys[typ]; ok {
		return p.T(key)
	}
	return typ
}

// requestsPanel starts a page of the requests: only an administrator of a
// core with the personal data section opens it.
func (h *Handler) requestsPanel(w http.ResponseWriter, r *http.Request, titleKey string) (*panelPage, bool) {
	p, ok := h.panel(w, r, titleKey)
	if !ok || !h.privacyPanel(w, r, p) {
		return nil, false
	}
	return p, true
}

func (h *Handler) requestList(w http.ResponseWriter, r *http.Request) {
	p, ok := h.requestsPanel(w, r, "privacy.title")
	if !ok {
		return
	}
	state := r.URL.Query().Get("state")
	switch state {
	case "":
		state = core.RequestsOpen
	case core.RequestsClosed:
	default:
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	list, err := h.core.AdminRequests(r.Context(), p.who, state)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	page := requestsPage{panelPage: p, Closed: state == core.RequestsClosed}
	for _, s := range privacySections {
		page.Sections = append(page.Sections, navItem{Href: s.href, Label: p.T(s.key), Current: s.href == pathRequests})
	}
	page.Filter = p.Pills(p.T("request.show"), []filterView{
		{Href: pathRequests, Label: p.T("request.filter.open", "n", p.Num(list.Open)), Current: !page.Closed},
		{Href: pathRequests + "?state=" + core.RequestsClosed, Label: p.T("request.filter.closed", "n", p.Num(list.Closed)), Current: page.Closed},
	})
	cat := p.Catalog()
	for i := range list.Items {
		q := &list.Items[i]
		row := requestRow{Name: q.Name, Account: q.Account, Type: p.requestTitle(q.Type), Source: p.T("request.source." + q.Source),
			Sent: cat.DayYear(q.Created), Consider: p.termText(q.Consider), Due: p.termText(q.Due), Href: requestHref(q.ID)}
		if row.Name == "" {
			row.Name = q.Account
		}
		row.Label = p.T("request.open_label", "name", row.Name)
		if q.Open() {
			row.ConsiderChip, row.DueChip = p.considerChip(q.Consider), p.dueChip(q.Due)
		} else {
			row.Closed, row.Outcome = cat.DayYear(*q.Closed), p.outcomeChip(q.Outcome)
		}
		page.Rows = append(page.Rows, row)
	}
	h.render.Render(w, http.StatusOK, "requests", page)
}

func (h *Handler) requestOne(w http.ResponseWriter, r *http.Request) {
	p, ok := h.requestsPanel(w, r, "privacy.title")
	if !ok {
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" || !idOK(id) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.requestPage(w, r, p, id, http.StatusOK, func(*requestPage) {})
}

// requestPage writes the page of a request; change adds the values and
// the messages of a refused form.
func (h *Handler) requestPage(w http.ResponseWriter, r *http.Request, base *panelPage, id string, status int, change func(*requestPage)) {
	q, err := h.core.AdminRequest(r.Context(), base.who, id)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	cat := base.Catalog()
	p := requestPage{panelPage: base, ID: q.ID, Type: base.requestTitle(q.Type), UserName: q.Account, Person: q.Name,
		Note: q.Note, Consider: base.termText(q.Consider), Due: base.termText(q.Due), Comment: q.Comment,
		Open: q.Open(), Copy: q.Type == core.RequestCopy, Max: core.RequestAnswerMaxLen}
	p.Title = p.Type + " · " + p.T("brand.name")
	if p.Person == "" {
		p.Person = q.Account
	}
	p.Crumbs = []crumb{{Href: pathPrivacy, Text: p.T("privacy.title")}, {Href: pathRequests, Text: p.T("privacy.section.requests")}, {Text: p.Person}}
	switch {
	case q.DirID != "":
		p.PersonHref = pathDirUser + "?" + url.Values{"id": {q.DirID}}.Encode()
	case q.Name != "":
		p.PersonHref = pathUser + "?" + url.Values{"account": {q.Account}}.Encode()
	}
	p.Sent = p.T("request.sent."+q.Source, "date", cat.DayYear(q.Created))
	p.AnswerHint = p.T("request.answer.hint_page")
	if q.Source == core.SourceLetter {
		p.AnswerHint = p.T("request.answer.hint_letter")
	}
	if q.Open() {
		p.State = p.openChip(&q)
	} else {
		p.State = p.outcomeChip(q.Outcome)
		p.ClosedAt, p.Outcome, p.Reply = cat.DayYear(*q.Closed), p.outcomeChip(q.Outcome), q.Answer
		if p.Copy && q.Outcome == core.OutcomeRefused {
			p.Reply = p.T("request.copy.refused_answer")
		}
		p.copyState(&q)
	}
	if p.Copy && q.Open() {
		p.copyForm(&q, h.copyDays(r, base))
	}
	change(&p)
	h.render.Render(w, status, "request", p)
}

// copyDays is the number of days a copy waits for its download; 0 when
// the settings cannot be read.
func (h *Handler) copyDays(r *http.Request, base *panelPage) int {
	s, err := h.core.AdminSettings(r.Context(), base.who)
	if err != nil || s.Privacy == nil {
		return 0
	}
	return s.Privacy.Effective.Days[copyDaysKey]
}

// copyForm fills the form of the copy of an open request: the language of
// the request first, else that of the page.
func (p *requestPage) copyForm(q *core.DataRequest, days int) {
	if days > 0 {
		key := "request.copy.hint_page"
		if q.Source == core.SourceLetter {
			key = "request.copy.hint_letter"
		}
		p.CopyHint = p.N(key, days)
	}
	lang := q.Lang
	if lang != ui.LangEN && lang != ui.LangUK {
		lang = p.Lang
	}
	for _, l := range []string{ui.LangUK, ui.LangEN} {
		p.Langs = append(p.Langs, optionView{Value: l, Label: p.T("menu.lang." + l), Checked: l == lang})
	}
}

// copyState describes the copy of a closed request; the copy of a
// written request is offered while it is kept.
func (p *requestPage) copyState(q *core.DataRequest) {
	until := ""
	if q.CopyUntil != nil {
		until = p.Catalog().DayYear(*q.CopyUntil)
	}
	switch {
	case q.Copy == core.CopyReady && q.Source == core.SourceLetter:
		p.CopyState, p.Download = p.T("request.copy.ready_letter", "date", until), true
	case q.Copy == core.CopyReady:
		p.CopyState = p.T("request.copy.ready_page", "date", until)
	case q.Copy == core.CopyDownloaded:
		p.CopyState = p.T("request.copy.downloaded")
	case q.Copy == core.CopyExpired:
		p.CopyState = p.T("request.copy.expired")
	}
}

// openChip is the state of an open request: the term that needs
// attention, or that it waits for an answer.
func (p *panelPage) openChip(q *core.DataRequest) ui.Chip {
	if t, ok := termDay(q.Due); ok {
		switch n := daysUntil(t, p.Now); {
		case n < 0:
			return ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("request.state.passed")}
		case n <= dueSoon:
			return ui.Chip{Kind: "warn", Icon: "warning", Text: p.T("request.state.due", "date", p.termText(q.Due))}
		}
	}
	if t, ok := termDay(q.Consider); ok {
		switch daysUntil(t, p.Now) {
		case 0:
			return ui.Chip{Kind: "warn", Icon: "warning", Text: p.T("request.state.today")}
		case considerSoon:
			return ui.Chip{Kind: "warn", Icon: "warning", Text: p.T("request.state.tomorrow")}
		}
	}
	return ui.Chip{Icon: "clock", Text: p.T("request.state.open")}
}

// requestText reads a text of a request form: line breaks as \n, a tab as
// a space, without the spaces around it.
func requestText(r *http.Request, name string) string { return noticeText(r, name) }

// requestTextOK checks a text as the core does: its length and no control
// characters but line breaks.
func requestTextOK(s string, limit int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > limit {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' {
			return false
		}
	}
	return true
}

func (h *Handler) requestClose(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	id, outcome := r.PostForm.Get("id"), r.PostForm.Get("outcome")
	if id == "" || !idOK(id) || (outcome != core.OutcomeDone && outcome != core.OutcomeRefused) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	answer := requestText(r, "answer")
	again := func(status int, msg string) {
		h.requestPage(w, r, p, id, status, func(rp *requestPage) { rp.Answer, rp.AnswerError = answer, msg })
	}
	if !requestTextOK(answer, core.RequestAnswerMaxLen) {
		again(http.StatusUnprocessableEntity, p.T("request.answer.too_long", "n", strconv.Itoa(core.RequestAnswerMaxLen)))
		return
	}
	_, err := h.core.AdminRequestClose(r.Context(), p.who, id, outcome, answer)
	switch {
	case err == nil:
		web.Redirect(w, withNotice(requestHref(id), "request-closed"))
	case errors.Is(err, core.ErrRequestClosed):
		web.Redirect(w, withNotice(requestHref(id), "changed"))
	case errors.Is(err, core.ErrInvalid):
		// The answer is required for a request from the user page.
		again(http.StatusUnprocessableEntity, p.T("request.answer.required"))
	default:
		h.refused(w, r, err)
	}
}

// copyForm forms the copy of a request for a copy with a 2FA code; the
// refusal of the same form goes to requestClose.
func (h *Handler) copyForm(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	id, lang := r.PostForm.Get("id"), r.PostForm.Get("lang")
	if id == "" || !idOK(id) || (lang != ui.LangEN && lang != ui.LangUK) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	again := func(status int, msg string) {
		h.requestPage(w, r, p, id, status, func(rp *requestPage) {
			rp.CodeError = msg
			for i := range rp.Langs {
				rp.Langs[i].Checked = rp.Langs[i].Value == lang
			}
		})
	}
	code, codeOK := codeField(r)
	if !codeOK || code == "" {
		again(http.StatusForbidden, p.T("dir.code.refused"))
		return
	}
	_, err := h.core.AdminCopyForm(r.Context(), p.who, id, lang, code)
	switch {
	case err == nil:
		web.Redirect(w, withNotice(requestHref(id), "copy-formed"))
	case errors.Is(err, core.ErrCode):
		again(http.StatusForbidden, p.T("dir.code.refused"))
	case errors.Is(err, core.ErrRequestClosed):
		web.Redirect(w, withNotice(requestHref(id), "changed"))
	default:
		h.refused(w, r, err)
	}
}

// copyFile hands over the copy of a written request: an HTML file to
// save, under a policy that lets nothing in it run.
func (h *Handler) copyFile(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	id := r.PostForm.Get("id")
	if id == "" || !idOK(id) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	code, codeOK := codeField(r)
	if !codeOK || code == "" {
		h.requestPage(w, r, p, id, http.StatusForbidden, func(rp *requestPage) { rp.CodeError = rp.T("dir.code.refused") })
		return
	}
	data, err := h.core.AdminCopyFile(r.Context(), p.who, id, code)
	switch {
	case err == nil:
	case errors.Is(err, core.ErrCode):
		h.requestPage(w, r, p, id, http.StatusForbidden, func(rp *requestPage) { rp.CodeError = rp.T("dir.code.refused") })
		return
	case errors.Is(err, core.ErrNoCopy):
		// The term passed meanwhile: the page says what became of it.
		web.Redirect(w, withNotice(requestHref(id), "changed"))
		return
	default:
		h.refused(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+core.CopyFileName+`"`)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data) //nolint:errcheck,gosec // an attachment under a sandbox policy with nosniff, not a page; the client went away
}

func (h *Handler) letterForm(w http.ResponseWriter, r *http.Request) {
	p, ok := h.requestsPanel(w, r, "request.letter.title")
	if !ok {
		return
	}
	h.letterPage(w, p, http.StatusOK, func(*letterPage) {})
}

// letterPage writes the form of a written request; change adds the values
// and the messages of a refused form.
func (h *Handler) letterPage(w http.ResponseWriter, base *panelPage, status int, change func(*letterPage)) {
	p := letterPage{panelPage: base, Today: dateValue(base.Now), MaxNote: core.RequestNoteMaxLen, MaxText: core.RequestCommentMaxLen,
		MaxTextNote: strconv.Itoa(core.RequestCommentMaxLen)}
	p.Received = p.Today
	p.Crumbs = []crumb{{Href: pathPrivacy, Text: p.T("privacy.title")}, {Href: pathRequests, Text: p.T("privacy.section.requests")},
		{Text: p.T("request.letter.title")}}
	for _, t := range core.RequestTypes {
		p.Types = append(p.Types, optionView{Value: t, Label: p.requestTitle(t), Checked: t == core.RequestCopy})
	}
	change(&p)
	h.render.Render(w, status, "request_letter", p)
}

func (h *Handler) letterRegister(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	in := core.DataRequestNew{Account: field(r, "account"), Type: r.PostForm.Get("type"), Note: requestText(r, "note"),
		Received: field(r, "received"), Comment: requestText(r, "comment")}
	if _, known := requestTypeKeys[in.Type]; !known {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	msgs := letterPage{}
	if in.Account == "" || len(in.Account) > maxAccountLen {
		msgs.AccountError = p.T("request.letter.account_error")
	}
	if in.Note == "" || !requestTextOK(in.Note, core.RequestNoteMaxLen) || strings.Contains(in.Note, "\n") {
		msgs.NoteError = p.T("request.letter.note_error", "n", strconv.Itoa(core.RequestNoteMaxLen))
	}
	if day, err := time.ParseInLocation(dateLayout, in.Received, time.Local); err != nil || daysUntil(day, p.Now) > 0 {
		msgs.ReceivedError = p.T("request.letter.received_error")
	}
	if !requestTextOK(in.Comment, core.RequestCommentMaxLen) {
		msgs.CommentError = p.T("request.letter.comment_error", "n", strconv.Itoa(core.RequestCommentMaxLen))
	}
	again := func(status int, m letterPage) {
		h.letterPage(w, p, status, func(lp *letterPage) {
			lp.User, lp.Note, lp.Received, lp.Comment = in.Account, in.Note, in.Received, in.Comment
			for i := range lp.Types {
				lp.Types[i].Checked = lp.Types[i].Value == in.Type
			}
			lp.AccountError, lp.TypeError, lp.NoteError, lp.ReceivedError, lp.CommentError = m.AccountError, m.TypeError, m.NoteError, m.ReceivedError, m.CommentError
		})
	}
	if msgs.AccountError != "" || msgs.NoteError != "" || msgs.ReceivedError != "" || msgs.CommentError != "" {
		again(http.StatusUnprocessableEntity, msgs)
		return
	}
	q, err := h.core.AdminRequestRegister(r.Context(), p.who, in)
	switch {
	case err == nil:
		web.Redirect(w, withNotice(requestHref(q.ID), "request-registered"))
	case errors.Is(err, core.ErrNotFound):
		again(http.StatusUnprocessableEntity, letterPage{AccountError: p.T("request.letter.account_unknown")})
	case errors.Is(err, core.ErrRequestOpen):
		again(http.StatusConflict, letterPage{TypeError: p.T("request.letter.type_open")})
	case errors.Is(err, core.ErrInvalid):
		again(http.StatusUnprocessableEntity, letterPage{ReceivedError: p.T("request.letter.received_error")})
	default:
		h.refused(w, r, err)
	}
}

// logRow is one entry of the log on the card.
type logRow struct {
	ISO     string
	When    string
	Who     string
	System  bool
	Role    string
	Action  string
	Purpose string
}

// logView is the section of the log on the card.
type logView struct {
	Rows []logRow
	// Range, Prev and Next page the log.
	Range string
	Prev  string
	Next  string
	// Locked tells that the storage is locked and the log is not read.
	Locked bool
}

// logWhatKeys name the entries whose kind says more than the fields.
var logWhatKeys = map[string]string{ //nolint:gosec // G101: catalog keys of the log labels, no credentials
	"collect/record": "log.collect_record", "collect/copy": "log.collect_copy",
	"restrict/block": "log.block", "change/block": "log.unblock", "change/name": "log.name", "change/role": "log.role", "delete/totp": "log.totp", "delete/app_password": "log.app_password",
	"restrict/disabled": "log.disabled", "change/disabled": "log.enabled",
	"restrict/deletion": "log.deleted", "change/deletion": "log.restored",
	"export/acknowledgements": "log.export_acks", "export/notice_unread": "log.export_unread", "export/copy": "log.export_copy", "export/copy_download": "log.download_copy",
	"restrict/password": "log.must_change", "export/password_age": "log.export_password_age",
	"delete/secrets": "log.delete_secrets", "delete/anonymise": "log.anonymise",
	"export/recording": "log.export_recording", "view/recording": "log.view_recording",
	"export/diagnostics": "log.export_diagnostics", "view/log": "log.view_log", "view/request": "log.view_request",
	"view/change_values": "log.view_changes",
	"link/password":      "log.link_password", "link/totp": "log.link_totp", "link/console": "log.link_console",
	"request/registered": "log.request_registered", "request/closed": "log.request_closed",
}

// logRoleKeys name the roles of the log.
var logRoleKeys = map[string]string{
	core.RoleAdmin: "role.admin", core.RoleOperator: "role.operator", core.RoleViewer: "role.viewer", "api": "log.role_api",
}

// logPurposeKeys name the purposes of the log.
var logPurposeKeys = map[string]string{core.PurposeRecords: "log.purpose.records", core.PurposeAccount: "log.purpose.account"}

// cardLog reads page n of the log of an account for the card of an
// administrator; base is the address of the card. Without a storage the
// card has no log.
func (h *Handler) cardLog(r *http.Request, p *userPage, account, base string, n int, fields []core.DirField) {
	if !p.Admin() {
		return
	}
	if n < 1 {
		n = 1
	}
	l, err := h.core.AdminUserLog(r.Context(), p.who, account, n)
	switch {
	case err == nil:
	case errors.Is(err, core.ErrStoreLocked):
		p.Log = &logView{Locked: true}
		return
	default:
		if !errors.Is(err, core.ErrNotFound) && !errors.Is(err, core.ErrConflict) {
			h.log.Warn("the log of the card is not read", "err", err)
		}
		return
	}
	v := &logView{}
	cat := p.Catalog()
	for i := range l.Entries {
		v.Rows = append(v.Rows, p.logRow(cat, &l.Entries[i], fields))
	}
	if l.Total > 0 && len(l.Entries) > 0 {
		from := (n-1)*core.LogPageSize + 1
		v.Range = p.T("users.range", "from", p.Num(from), "to", p.Num(from+len(l.Entries)-1), "total", p.Num(l.Total))
		if n > 1 {
			v.Prev = base + "&log=" + strconv.Itoa(n-1) + "#log-h"
		}
		if from+len(l.Entries)-1 < l.Total {
			v.Next = base + "&log=" + strconv.Itoa(n+1) + "#log-h"
		}
	}
	p.Log = v
}

// logRow renders an entry of the log.
func (p *userPage) logRow(cat *ui.Catalog, e *core.LogEntry, fields []core.DirField) logRow {
	row := logRow{ISO: ui.ISO(e.Time), When: cat.DayTime(e.Time, p.Now), Who: e.By, Role: "—"}
	if e.By == "" {
		row.Who, row.System = p.T("user.history.system"), true
	}
	if key, ok := logRoleKeys[e.Role]; ok {
		row.Role = p.T(key)
	}
	what := ""
	if len(e.What) > 0 {
		what = e.What[0]
	}
	switch key, ok := logWhatKeys[e.Action+"/"+what]; {
	case ok:
		row.Action = p.T(key)
	case e.Action == core.LogView:
		row.Action = p.T("log.view")
	case e.Action == core.LogChange && len(e.What) > 0:
		row.Action = p.T("log.change", "fields", strings.Join(attrLabels(p.panelPage, e.What, fields), ", "))
	default:
		row.Action = p.T("log.action." + e.Action)
	}
	switch {
	case e.Request != nil:
		row.Purpose = p.T("log.purpose.request", "type", p.requestTitle(e.Request.Type), "date", cat.DayYear(e.Request.Created))
	default:
		if key, ok := logPurposeKeys[e.Purpose]; ok {
			row.Purpose = p.T(key)
		}
	}
	return row
}

// logPage reads the page of the log an address names: 0 without one,
// false for a value the card never links.
func logPage(in url.Values) (int, bool) {
	raw := in.Get("log")
	if raw == "" {
		return 0, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 1<<20 {
		return 0, false
	}
	return n, true
}
