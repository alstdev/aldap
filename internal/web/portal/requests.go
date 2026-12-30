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
	pathCopy       = "/request/copy"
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
	// ID is the request; Ready offers its copy of data until Until,
	// with the 2FA code when TOTP; CopyState says what became of a copy
	// that is gone.
	ID        string
	Ready     bool
	ReadyChip ui.Chip
	Until     string
	TOTP      bool
	CopyState string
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

// requestIDOK checks the id of a request in an address or a form.
func requestIDOK(id string) bool {
	return id != "" && len(id) <= maxRequestID && !strings.ContainsAny(id, "/?#")
}

func (h *Handler) requestView(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	id := r.URL.Query().Get("id")
	if !requestIDOK(id) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.requestShow(w, r, who, id, http.StatusOK)
}

// requestShow writes the page of a request; a status other than 200 says
// that the copy was not handed over: the password or the code was refused,
// or, with 503, could not be checked.
func (h *Handler) requestShow(w http.ResponseWriter, r *http.Request, who core.Caller, id string, status int) {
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
	p := requestPage{page: h.start(w, r, key), ID: q.ID, Open: q.Open(), Comment: q.Comment}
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
		if !h.copyState(w, r, who, &p, &q) {
			return
		}
	}
	switch {
	case status == http.StatusOK:
	case status == http.StatusServiceUnavailable:
		p.Error = p.T("portal.applink.password.down")
	case p.TOTP:
		p.Error = p.T("portal.change.failed.code")
	default:
		p.Error = p.T("portal.change.failed.password")
	}
	h.render.Render(w, status, "request", p)
}

// copyState fills the copy of data of a closed request: the form while
// the copy waits, else what became of it. ok is false when the answer is
// written.
func (h *Handler) copyState(w http.ResponseWriter, r *http.Request, who core.Caller, p *requestPage, q *core.PortalRequest) bool {
	switch q.Copy {
	case core.CopyReady:
		acc, err := h.core.PortalAccount(r.Context(), who)
		if err != nil {
			h.refused(w, r, err)
			return false
		}
		p.Ready, p.TOTP = true, acc.TOTP
		p.ReadyChip = ui.Chip{Kind: "ok", Text: p.T("portal.copy.ready")}
		if q.CopyUntil != nil {
			p.Until = p.Catalog().DayYear(*q.CopyUntil)
		}
	case core.CopyDownloaded:
		p.CopyState = p.T("portal.copy.downloaded")
	case core.CopyExpired:
		p.CopyState = p.T("portal.copy.expired")
	}
	return true
}

// requestCopy hands the person the copy of data of a request once, after
// the current password and, with an authenticator application, the 2FA
// code; a wrong one reads the same and counts as a failed sign-in in the
// core.
func (h *Handler) requestCopy(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	id := r.PostForm.Get("id")
	if !requestIDOK(id) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	current, otp := r.PostForm.Get("current"), otpField(r)
	failed := func() { h.requestShow(w, r, who, id, http.StatusUnauthorized) }
	if current == "" || len(current) > maxPassword {
		failed()
		return
	}
	data, err := h.core.PortalCopy(r.Context(), who, id, current, otp)
	switch {
	case err == nil:
	case errors.Is(err, core.ErrCredentials), errors.Is(err, core.ErrCode), errors.Is(err, core.ErrInvalid):
		failed()
		return
	case errors.Is(err, core.ErrNoCopy):
		// Downloaded or past its term meanwhile: the page says which.
		web.Redirect(w, requestHref(id))
		return
	case errors.Is(err, core.ErrUnavailable):
		// The directory did not answer: the copy stays.
		h.quiet.Warn("copy of data not handed over", "err", err)
		h.requestShow(w, r, who, id, http.StatusServiceUnavailable)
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
	_, _ = w.Write(data) //nolint:errcheck // an attachment under a sandbox policy with nosniff, not a page; the client went away
}
