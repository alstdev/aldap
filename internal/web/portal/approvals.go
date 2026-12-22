package portal

// This file: «Sign-in requests», where the person confirms the own sign-ins
// to applications (SPEC §36.3) and opens sign-in ahead to those that wait
// for nobody (SPEC §36.5, windows.go). The core lists the requests of the account
// of the session and takes one answer to each, signed by the browser. The
// list follows what waits while the page is open: the script asks for a
// small picture that loads only when the list changed, so the pages need no
// connect-src, and without scripts there is a button. None of that extends
// the session.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

const (
	// pathApprove is also the address of a link to a request: its
	// identifier follows "#", so it never reaches the server, and the link
	// itself answers nothing.
	pathApprove = "/approve"
	// pathApproveChanged tells the script whether the list changed.
	pathApproveChanged = "/approve/changed"
	// keyRefresh marks the page the script asked for: nobody touched it,
	// so the session is not extended.
	keyRefresh = "refresh"
	// approvalID is the length of the identifier of a request.
	approvalID = 32
)

// approvalsRefresh is how often the open page asks for a change.
const approvalsRefresh = 3 * time.Second

// approvalView is a request as the page shows it.
type approvalView struct {
	ID, Title, Address string
	// Asked and Until are the times of the request and of its end.
	Asked, AskedISO, Until, UntilISO string
	// Answers are the buttons; empty when the browser cannot sign or the
	// person answers elsewhere, and Where says where then.
	Answers []answerView
	Where   string
}

// answerView is one button of a request with what the browser signs.
type answerView struct {
	Answer, Digest, Text, Label, Class string
}

// approvalsPage is the data of the page.
type approvalsPage struct {
	*page
	Requests []approvalView
	// Coded: the session may answer; Asks: an application asks at every
	// sign-in; Paused says until when the approvals are stopped.
	Coded, Asks bool
	Paused      string
	// Windows are the applications the person opens sign-in to ahead,
	// SignIns the last sign-ins to them.
	Windows []windowView
	SignIns []signInView
	// Sign is what the browser signs an answer with.
	Sign signing
	// Seen is the state of the list the page shows; Refresh how often, in
	// milliseconds, the script asks for a change.
	Seen    string
	Refresh int64
	// ChangePassword offers to change the own password after «This was
	// not me».
	ChangePassword bool
}

// answerNotices are the texts after what the person did.
var answerNotices = map[string]string{
	core.AnswerApprove: "portal.approvals.approved", core.AnswerDeny: "portal.approvals.denied", core.AnswerNotMe: "portal.approvals.not_me",
	noticeOpened: "portal.approvals.ahead.opened", noticeClosed: "portal.approvals.ahead.closed", noticeAlarm: "portal.approvals.ahead.alarm",
}

// approvalsState is what the page shows of the list: another value is a
// change.
func approvalsState(a *core.PortalApprovals) string {
	parts := []string{"list"}
	if a.Coded {
		parts = append(parts, "coded")
	}
	for i := range a.Requests {
		parts = append(parts, a.Requests[i].ID)
	}
	if a.PausedUntil != nil {
		parts = append(parts, a.PausedUntil.UTC().Format(time.RFC3339Nano))
	}
	for i := range a.Windows {
		if w := &a.Windows[i]; w.OpenUntil != nil {
			parts = append(parts, w.App, w.OpenUntil.UTC().Format(time.RFC3339Nano))
		}
	}
	for i := range a.SignIns {
		parts = append(parts, a.SignIns[i].ID, strconv.Itoa(a.SignIns[i].Count))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:8])
}

// approvalsPage shows the requests that wait.
func (h *Handler) approvalsPage(w http.ResponseWriter, r *http.Request) {
	who := h.caller(r)
	if who.Session == "" {
		// The sign-in comes first and leads back here; the request a link
		// names after # stays with the address.
		web.Redirect(w, pathSignIn+"?"+keyNext+"="+nextApprovals)
		return
	}
	q := r.URL.Query()
	var sess core.PortalSession
	if !q.Has(keyRefresh) {
		var ok bool
		if who, sess, ok = h.session(w, r, ""); !ok {
			return
		}
	}
	p, ok := h.approvalsOf(w, r, who)
	if !ok {
		return
	}
	p.Trusted = sess.Trusted
	notice := q.Get("notice")
	if key, ok := answerNotices[notice]; ok {
		p.Notice = p.T(key)
		p.ChangePassword = (notice == core.AnswerNotMe || notice == noticeAlarm) && (!sess.DirectoryPassword || sess.WholePage)
	}
	h.render.Render(w, p.Sign.status(), "approvals", p)
}

// approvalsOf reads the requests of the person. ok is false when the answer
// is written.
func (h *Handler) approvalsOf(w http.ResponseWriter, r *http.Request, who core.Caller) (*approvalsPage, bool) {
	list, err := h.core.PortalApprovals(r.Context(), who)
	if err != nil {
		h.approvalsRefused(w, r, err)
		return nil, false
	}
	p := &approvalsPage{page: h.start(w, r, "portal.approvals.title"), Coded: list.Coded, Asks: list.Asks || len(list.Requests) > 0, Seen: approvalsState(&list), Refresh: approvalsRefresh.Milliseconds()}
	p.CSRF, p.Back = who.CSRF, pathApprove
	if list.PausedUntil != nil {
		p.Paused = p.T("portal.approvals.paused", "until", p.Catalog().DayTime(*list.PausedUntil, p.Now))
	}
	if !list.Coded || len(list.Requests)+len(list.Windows)+len(list.SignIns) == 0 {
		return p, true
	}
	var ok bool
	if p.Sign, ok = h.signing(w, r, who, p.page); !ok {
		return nil, false
	}
	for i := range list.Requests {
		p.Requests = append(p.Requests, p.approvalView(&list.Requests[i], p.Sign.Trouble == ""))
	}
	p.windowViews(&list, p.Sign.Trouble == "")
	if n := len(p.Requests); n > 0 {
		// The tab tells how many wait.
		p.Title = "(" + p.Catalog().Num(n) + ") " + p.Title
	}
	return p, true
}

// approvalsRefused answers a refusal of the core: an ended session leads to
// the sign-in and back here.
func (h *Handler) approvalsRefused(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, core.ErrSession) {
		h.cookies.ClearSession(w)
		web.Redirect(w, pathSignIn+"?notice=ended&"+keyNext+"="+nextApprovals)
		return
	}
	h.refused(w, r, err)
}

func (p *approvalsPage) approvalView(a *core.PortalApproval, buttons bool) approvalView {
	const clock, iso = "15:04:05", "2006-01-02T15:04:05Z"
	v := approvalView{ID: a.ID, Title: a.Title, Address: a.ClientIP, Asked: a.Requested.Local().Format(clock), AskedISO: a.Requested.UTC().Format(iso),
		Until: a.Expires.Local().Format(clock), UntilISO: a.Expires.UTC().Format(iso)}
	if a.Elsewhere {
		v.Where = p.elsewhere("portal.approvals.elsewhere", a.Systems)
		return v
	}
	if !buttons {
		return v
	}
	for _, b := range []answerView{
		{Answer: core.AnswerApprove, Text: "portal.approvals.approve", Label: "portal.approvals.approve_label", Class: "btn"},
		{Answer: core.AnswerDeny, Text: "portal.approvals.deny", Label: "portal.approvals.deny_label", Class: "btn-plain"},
		{Answer: core.AnswerNotMe, Text: "portal.approvals.alarm", Label: "portal.approvals.alarm_label", Class: "btn-plain btn-danger"},
	} {
		b.Digest = b.Answer + ":" + a.ID
		b.Text, b.Label = p.T(b.Text), p.T(b.Label, "name", a.Title)
		v.Answers = append(v.Answers, b)
	}
	return v
}

// elsewhere names the systems where the person does what this page may not;
// key is the text for them.
func (p *page) elsewhere(key string, systems []string) string {
	if len(systems) == 0 {
		return p.T("portal.approvals.nowhere")
	}
	return p.T(key, "systems", strings.Join(systems, ", "))
}

// answer passes the answer of the person on. Every answer leads back to the
// list with what it did.
func (h *Handler) answer(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	id, answer := field(r, "id", approvalID), field(r, "answer", len(core.AnswerApprove))
	if len(id) != approvalID || answerNotices[answer] == "" {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	h.acted(w, r, who, answer, h.core.PortalAnswer(r.Context(), who, id, answer, signed(r)))
}

// acted answers what the person did on the page: back to the list with
// what it did, or the list with why the core refused it.
func (h *Handler) acted(w http.ResponseWriter, r *http.Request, who core.Caller, notice string, err error) {
	if err == nil {
		web.Redirect(w, pathApprove+"?"+url.Values{"notice": {notice}}.Encode())
		return
	}
	if !slices.ContainsFunc([]error{core.ErrApprovalGone, core.ErrApprovalsPaused, core.ErrNoCode, core.ErrUnsigned, core.ErrChallenge, core.ErrAddress, core.ErrSessionKey},
		func(known error) bool { return errors.Is(err, known) }) {
		h.approvalsRefused(w, r, err)
		return
	}
	p, ok := h.approvalsOf(w, r, who)
	if !ok {
		return
	}
	status := http.StatusForbidden
	switch {
	case errors.Is(err, core.ErrApprovalGone):
		p.Error, status = p.T("portal.approvals.gone"), http.StatusConflict
		if notice == noticeClosed || notice == noticeAlarm {
			p.Error = p.T("portal.approvals.ahead.gone")
		}
	case errors.Is(err, core.ErrApprovalsPaused):
		// The page says itself until when.
		status = http.StatusConflict
		if p.Paused == "" {
			p.Error = p.T("portal.sign.stale")
		}
	case errors.Is(err, core.ErrNoCode):
		p.Coded = false
	default:
		p.refusedSign(&p.Sign, err)
	}
	h.render.Render(w, status, "approvals", p)
}

// changedPicture is the smallest picture a browser loads: the script hears
// of a change by its load event.
var changedPicture = []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")

// approvalsChanged answers the script of the open page: a picture when the
// list is another one than the page shows or the session ended, nothing
// otherwise.
func (h *Handler) approvalsChanged(w http.ResponseWriter, r *http.Request) {
	list, err := h.core.PortalApprovals(r.Context(), h.caller(r))
	changed := errors.Is(err, core.ErrSession) || err == nil && approvalsState(&list) != r.URL.Query().Get("seen")
	w.Header().Set("Cache-Control", "no-store")
	if !changed {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "image/gif")
	_, _ = w.Write(changedPicture) //nolint:errcheck // the browser left; it asks again
}
