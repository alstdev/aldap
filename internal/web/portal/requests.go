package portal

// This file: the data requests of the person (SPEC §27.4) and the block
// «Changes of your data» (SPEC §27.11).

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
	pathRequestNew = "/requests/new"
	pathRequest    = "/request"
)

// maxRequestID bounds the id of a request in an address.
const maxRequestID = 64

// requestTypeKeys name the types of a request.
var requestTypeKeys = map[string]string{
	core.RequestCopy: "request.type.copy", core.RequestRectify: "request.type.rectify",
	core.RequestErase: "request.type.erase", core.RequestObject: "request.type.object",
}

// changeKeys describe a change of the data of the person.
var changeKeys = map[string]string{
	core.LogChange: "portal.changes.change", core.LogDelete: "portal.changes.delete", core.LogRestrict: "portal.changes.restrict",
}

// requestItem is a request in the list of the account page.
type requestItem struct {
	Type  string
	Sent  string
	State ui.Chip
	Href  string
	Label string
}

// changeItem is a row of «Changes of your data».
type changeItem struct {
	Day  string
	Text string
}

// privacyView is what the account page shows of personal data.
type privacyView struct {
	// Answer opens the first answer the person has not read yet.
	Answer   string
	Requests []requestItem
	// More reports that a type of request is free to send.
	More    bool
	Changes []changeItem
	// Days names the period of the changes; None says the period had
	// none.
	Days string
	None string
}

// requestHref is the address of a request.
func requestHref(id string) string { return pathRequest + "?" + url.Values{"id": {id}}.Encode() }

// privacy fills the parts of the account page about personal data.
func (p *accountPage) privacy(v *core.PortalPrivacy) {
	cat := p.Catalog()
	out := &privacyView{Days: p.N("portal.changes.days", v.ChangeDays), None: p.N("portal.changes.none", v.ChangeDays)}
	open := map[string]bool{}
	for i := range v.Requests {
		q := &v.Requests[i]
		item := requestItem{Type: p.T(requestTypeKeys[q.Type]), Sent: p.T("portal.requests.sent", "date", cat.DayYear(q.Created)),
			Href: requestHref(q.ID), Label: p.T("portal.requests.open_label", "date", cat.DayYear(q.Created))}
		switch {
		case q.Open():
			open[q.Type] = true
			item.State = ui.Chip{Icon: "clock", Text: p.T("portal.requests.due", "date", dueText(cat, q.Due))}
		case !q.Seen:
			item.State = ui.Chip{Kind: "ok", Text: p.T("portal.requests.answered")}
			if out.Answer == "" {
				out.Answer = item.Href
			}
		default:
			item.State = ui.Chip{Kind: "ok", Text: p.T("portal.requests.answered_on", "date", cat.DayYear(*q.Closed))}
		}
		out.Requests = append(out.Requests, item)
	}
	out.More = len(open) < len(core.RequestTypes)
	for _, c := range v.Changes {
		if key, ok := changeKeys[c.Kind]; ok {
			out.Changes = append(out.Changes, changeItem{Day: cat.DayYear(c.At), Text: p.T(key)})
		}
	}
	p.Privacy = out
}

// dueText writes the date by which an answer appears.
func dueText(cat *ui.Catalog, due string) string {
	t, err := time.ParseInLocation(core.DateLayout, due, time.Local)
	if err != nil {
		return due
	}
	return cat.DayYear(t)
}

// typeChoice is a type of request on the form.
type typeChoice struct {
	Value    string
	Label    string
	Hint     string
	Checked  bool
	Disabled bool
}

// requestNewPage is the form of a new request.
type requestNewPage struct {
	*page
	Types        []typeChoice
	Comment      string
	CommentError string
	TypeError    string
	Max          int
	MaxNote      string
}

// requestPage is the page of a request.
type requestPage struct {
	*page
	Type    string
	Sent    string
	Comment string
	Open    bool
	Due     string
	// Answered, Outcome and Answer describe the decision.
	Answered string
	Outcome  ui.Chip
	Answer   string
	// Contact is where to write about personal data.
	Contact string
	// CopyRefused marks a copy refused because the identity was not
	// confirmed.
	CopyRefused bool
	// JustSent is true right after the request was sent.
	JustSent bool
	SentChip ui.Chip
}

// requestTypeHints say what to write for each type.
var requestTypeHints = map[string]string{
	core.RequestCopy: "portal.request.hint.copy", core.RequestRectify: "portal.request.hint.rectify",
	core.RequestErase: "portal.request.hint.erase", core.RequestObject: "portal.request.hint.object",
}

// privacyAccount reads the account of the session for the pages of the
// requests; ErrNotFound without the personal data section.
func (h *Handler) privacyAccount(w http.ResponseWriter, r *http.Request, who core.Caller) (*core.PortalPrivacy, bool) {
	acc, err := h.core.PortalAccount(r.Context(), who)
	if err != nil {
		h.refused(w, r, err)
		return nil, false
	}
	if acc.Privacy == nil {
		h.Fail(w, r, http.StatusNotFound)
		return nil, false
	}
	return acc.Privacy, true
}

func (h *Handler) requestNewForm(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	priv, ok := h.privacyAccount(w, r, who)
	if !ok {
		return
	}
	p := h.requestNew(w, r, who, priv, "")
	h.render.Render(w, http.StatusOK, "request_new", p)
}

// requestNew is the form of a new request; chosen is the type to check.
func (h *Handler) requestNew(w http.ResponseWriter, r *http.Request, who core.Caller, priv *core.PortalPrivacy, chosen string) *requestNewPage {
	p := &requestNewPage{page: h.start(w, r, "portal.request.new_title"), Max: core.RequestCommentMaxLen,
		MaxNote: strconv.Itoa(core.RequestCommentMaxLen)}
	p.CSRF = who.CSRF
	open := map[string]bool{}
	for _, q := range priv.Requests {
		if q.Open() {
			open[q.Type] = true
		}
	}
	for _, t := range core.RequestTypes {
		c := typeChoice{Value: t, Label: p.T(requestTypeKeys[t]), Hint: p.T(requestTypeHints[t]), Disabled: open[t]}
		if c.Disabled {
			c.Hint = p.T("portal.request.hint.open")
		}
		p.Types = append(p.Types, c)
	}
	// The chosen type stays checked; a type that waits for an answer
	// gives its place to the first free one.
	pick := -1
	for i, c := range p.Types {
		if c.Disabled {
			continue
		}
		if c.Value == chosen {
			pick = i
			break
		}
		if pick < 0 {
			pick = i
		}
	}
	if pick >= 0 {
		p.Types[pick].Checked = true
	}
	return p
}

// commentOK checks a comment as the core does.
func commentOK(s string) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > core.RequestCommentMaxLen {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' {
			return false
		}
	}
	return true
}

func (h *Handler) requestCreate(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	typ := r.PostForm.Get("type")
	if _, known := requestTypeKeys[typ]; !known {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	comment := strings.TrimSpace(strings.NewReplacer("\r\n", "\n", "\r", "\n", "\t", " ").Replace(r.PostForm.Get("comment")))
	again := func(status int, change func(*requestNewPage)) {
		priv, ok := h.privacyAccount(w, r, who)
		if !ok {
			return
		}
		p := h.requestNew(w, r, who, priv, typ)
		p.Comment = comment
		change(p)
		h.render.Render(w, status, "request_new", p)
	}
	switch {
	case !commentOK(comment):
		again(http.StatusUnprocessableEntity, func(p *requestNewPage) { p.CommentError = p.T("portal.request.comment_long", "n", p.MaxNote) })
		return
	case comment == "" && typ != core.RequestCopy:
		again(http.StatusUnprocessableEntity, func(p *requestNewPage) { p.CommentError = p.T("portal.request.comment_required") })
		return
	}
	lang := ui.PickLang(web.Pref(r, web.CookieLang), r.Header.Get("Accept-Language"))
	q, err := h.core.PortalRequestCreate(r.Context(), who, typ, comment, lang)
	switch {
	case err == nil:
		web.Redirect(w, requestHref(q.ID)+"&notice=sent")
	case errors.Is(err, core.ErrRequestOpen):
		again(http.StatusConflict, func(p *requestNewPage) { p.TypeError = p.T("portal.request.hint.open") })
	case errors.Is(err, core.ErrInvalid):
		again(http.StatusUnprocessableEntity, func(p *requestNewPage) { p.CommentError = p.T("portal.request.comment_required") })
	default:
		h.refused(w, r, err)
	}
}

func (h *Handler) requestView(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" || len(id) > maxRequestID || strings.ContainsAny(id, "/?#") {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	q, err := h.core.PortalRequest(r.Context(), who, id)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	key, known := requestTypeKeys[q.Type]
	if !known {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	p := requestPage{page: h.start(w, r, key), Open: q.Open(), Comment: q.Comment}
	p.CSRF = who.CSRF
	cat := p.Catalog()
	p.Type = p.T(key)
	p.Sent = cat.DayYear(q.Created)
	p.Due = dueText(cat, q.Due)
	if p.JustSent = q.Open() && r.URL.Query().Get("notice") == "sent"; p.JustSent {
		p.SentChip = ui.Chip{Kind: "ok", Text: p.T("portal.request.sent")}
	}
	if !q.Open() {
		p.Answered, p.Answer, p.Contact = cat.DayYear(*q.Closed), q.Answer, q.Contact
		p.Outcome = ui.Chip{Kind: "ok", Text: p.T("request.outcome.done")}
		if q.Outcome == core.OutcomeRefused {
			p.Outcome = ui.Chip{Kind: "warn", Text: p.T("request.outcome.refused")}
			p.CopyRefused = q.Type == core.RequestCopy
		}
	}
	h.render.Render(w, http.StatusOK, "request", p)
}
