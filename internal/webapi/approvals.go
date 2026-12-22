package webapi

// This file: the requests of a person to confirm the own sign-ins to
// applications (SPEC §36.1–§36.3). Only the person answers them: a session
// of the user page whose sign-in passed the 2FA code, with the signature
// of the browser and from the address of that sign-in. The console lists
// the requests that wait and cancels them; it has no call that approves.

import (
	"errors"
	"net/http"
	"time"

	"aldap/internal/api"
	"aldap/internal/approve"
)

// SignApproval is the action of the user page that answers a request; its
// digest is ApprovalDigest.
const SignApproval = "approval"

// Answers of a person to a request.
const (
	AnswerApprove = "approve"
	AnswerDeny    = "deny"
	// AnswerNotMe is a denial that tells the administrators.
	AnswerNotMe = "not_me"
)

// answers are the decisions the answers of a person stand for.
var answers = map[string]approve.Decision{AnswerApprove: approve.Approved, AnswerDeny: approve.Denied, AnswerNotMe: approve.NotMe}

// ActionApprovalCancel is the admin_action of a request canceled in the
// console; its target is the account.
const ActionApprovalCancel = "approval_cancel"

// ErrApprovalGone refuses an answer to a request that does not wait:
// answered, expired, unknown or of another person. All look the same.
var ErrApprovalGone = errors.New("the request does not wait for an answer")

// ErrApprovalsPaused refuses to open sign-in while the approvals of the
// account are paused.
var ErrApprovalsPaused = errors.New("the approvals of the account are paused")

// SignWindow is the action of the user page that opens or closes sign-in
// ahead; its digest is WindowDigest.
const SignWindow = "approval-window"

// ApprovalDigest is what the browser signs of an answer: the answer and
// the request, or the listed sign-in.
func ApprovalDigest(answer, id string) string { return answer + ":" + id }

// WindowDigest is what the browser signs of opening or closing sign-in to
// an application.
func WindowDigest(open bool, app string) string {
	if open {
		return "open:" + app
	}
	return "close:" + app
}

// PortalApproval is a request as the person sees it.
type PortalApproval struct {
	ID string `json:"id"`
	// Title is the name of the application for people.
	Title string `json:"title"`
	// ClientIP is the address the sign-in came from: that of the server
	// of the application where people sign in on it.
	ClientIP  string    `json:"client_ip"`
	Requested time.Time `json:"requested"`
	Expires   time.Time `json:"expires"`
	// Elsewhere: the application takes no answer from this page; Systems
	// are the ones where the person can give it.
	Elsewhere bool     `json:"elsewhere,omitempty"`
	Systems   []string `json:"systems,omitempty"`
}

// PortalApprovals are the requests of the person that wait.
type PortalApprovals struct {
	// Coded: the session passed the 2FA code in force, so it may answer.
	// Without it nothing of the requests is told.
	Coded bool `json:"coded"`
	// Asks: an application asks the person at every sign-in.
	Asks     bool             `json:"asks"`
	Requests []PortalApproval `json:"requests"`
	// PausedUntil is the end of a pause of the approvals of the account;
	// absent without one.
	PausedUntil *time.Time `json:"paused_until,omitempty"`
	// Windows are the applications the person opens sign-in to ahead
	// (approve_mode = "ahead", SPEC §36.5), by title; SignIns the sign-ins
	// to them of the last day, newest first. A session that may not answer
	// is told only the titles.
	Windows []PortalWindow `json:"windows,omitempty"`
	SignIns []PortalSignIn `json:"sign_ins,omitempty"`
}

// PortalWindow is an application the person opens sign-in to ahead.
type PortalWindow struct {
	App   string `json:"app"`
	Title string `json:"title"`
	// OpenForS is for how long, in seconds, sign-in opens; OpenUntil its
	// end while it is open.
	OpenForS  int64      `json:"open_for_s"`
	OpenUntil *time.Time `json:"open_until,omitempty"`
	// Elsewhere and Systems as PortalApproval: sign-in is opened there; an
	// open one closes here too.
	Elsewhere bool     `json:"elsewhere,omitempty"`
	Systems   []string `json:"systems,omitempty"`
}

// PortalSignIn is a sign-in to such an application; repeats from the same
// address are one.
type PortalSignIn struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	ClientIP string `json:"client_ip"`
	// At is the time of the last of Count sign-ins.
	At    time.Time `json:"at"`
	Count int       `json:"count"`
	// Refused: sign-in was not open, so the application did not let in.
	Refused bool `json:"refused,omitempty"`
}

// PortalWindowSet opens or closes sign-in to an application; signed by the
// browser.
type PortalWindowSet struct {
	App  string `json:"app"`
	Open bool   `json:"open"`
	ActionProof
}

// PortalDisown is «This was not me» about a listed sign-in; signed by the
// browser.
type PortalDisown struct {
	ID string `json:"id"`
	ActionProof
}

// PortalApprovalAnswer answers a request; signed by the browser.
type PortalApprovalAnswer struct {
	ID     string `json:"id"`
	Answer string `json:"answer"`
	ActionProof
}

// PortalApprover is the part of Portal for the requests to confirm
// sign-ins. since is the sign-in of the session with the 2FA code: a
// session from before the 2FA in force was connected does not answer, as
// one that never passed a code.
type PortalApprover interface {
	// PortalApprovals lists the requests of the account that wait, oldest
	// first; api.ErrNotFound when no application of the person asks for
	// approval.
	PortalApprovals(key string, since time.Time) (PortalApprovals, error)
	// PortalAnswer answers the request id of the account:
	// ErrApprovalGone when it does not wait, ErrCode when the session may
	// not answer.
	PortalAnswer(key, id string, d approve.Decision, since time.Time) error
	// PortalWindow opens or closes sign-in of the account to an
	// application ahead: api.ErrNotFound when the application does not take
	// it, ErrApprovalsPaused while the approvals of the account are paused,
	// ErrApprovalGone when there is nothing to close, ErrCode as above.
	PortalWindow(key, app string, open bool, since time.Time) error
	// PortalDisown takes «This was not me» about the listed sign-in id:
	// sign-in to its application closes. ErrApprovalGone when it is not
	// listed, ErrCode as above.
	PortalDisown(key, id string, since time.Time) error
}

// codedSince is the sign-in of a session with the 2FA code; the zero time
// for a session without a checked code.
func codedSince(sess *session) time.Time {
	if !sess.coded {
		return time.Time{}
	}
	return sess.created
}

func (s *Server) handlePortalApprovals(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.portal(w)
	if !ok {
		return
	}
	out, err := p.PortalApprovals(c.sess.key, codedSince(c.sess))
	if err != nil {
		s.panelError(w, err)
		return
	}
	if out.Requests == nil {
		out.Requests = []PortalApproval{}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, out)
}

func (s *Server) handlePortalAnswer(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalApprovalAnswer
	if !decode(w, r, &req) {
		return
	}
	d, known := answers[req.Answer]
	if !known || req.ID == "" || len(req.ID) > maxParamLen {
		writeError(w, http.StatusBadRequest, "bad_request", "answer must be approve, deny or not_me, with the id of a request")
		return
	}
	s.approvalAction(w, c, SignApproval, ApprovalDigest(req.Answer, req.ID), req.ActionProof, func(p Portal, since time.Time) error {
		return p.PortalAnswer(c.sess.key, req.ID, d, since)
	})
}

func (s *Server) handlePortalWindow(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalWindowSet
	if !decode(w, r, &req) {
		return
	}
	if req.App == "" || len(req.App) > maxNameLen {
		writeError(w, http.StatusBadRequest, "bad_request", "app must name an application")
		return
	}
	s.approvalAction(w, c, SignWindow, WindowDigest(req.Open, req.App), req.ActionProof, func(p Portal, since time.Time) error {
		return p.PortalWindow(c.sess.key, req.App, req.Open, since)
	})
}

func (s *Server) handlePortalDisown(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalDisown
	if !decode(w, r, &req) {
		return
	}
	if req.ID == "" || len(req.ID) > maxParamLen {
		writeError(w, http.StatusBadRequest, "bad_request", "id must name a listed sign-in")
		return
	}
	s.approvalAction(w, c, SignApproval, ApprovalDigest(AnswerNotMe, req.ID), req.ActionProof, func(p Portal, since time.Time) error {
		return p.PortalDisown(c.sess.key, req.ID, since)
	})
}

// approvalAction does what the person confirmed about the own sign-ins: a
// session with the 2FA code, the signature of the browser over the action
// and its digest, and the address of the sign-in (SPEC §36.6).
func (s *Server) approvalAction(w http.ResponseWriter, c *call, action, digest string, proof ActionProof, do func(p Portal, since time.Time) error) {
	since := codedSince(c.sess)
	if since.IsZero() {
		s.codeNeeded(w)
		return
	}
	if !s.checkPageAction(w, c, action, digest, proof) {
		return
	}
	p, ok := s.portal(w)
	if !ok {
		return
	}
	switch err := do(p, since); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrApprovalGone):
		writeError(w, http.StatusConflict, "approval_gone", ErrApprovalGone.Error())
	case errors.Is(err, ErrApprovalsPaused):
		writeError(w, http.StatusConflict, "approvals_paused", ErrApprovalsPaused.Error())
	case errors.Is(err, ErrCode):
		s.codeNeeded(w)
	default:
		s.panelError(w, err)
	}
}

// codeNeeded refuses an answer of a session without the 2FA code.
func (s *Server) codeNeeded(w http.ResponseWriter) {
	writeError(w, http.StatusForbidden, "session_without_code", "sign in with a 2FA code to answer requests")
}

// homeApprovals puts on the home page how many requests wait and which
// applications the person opens sign-in to ahead; nothing when no
// application of the person asks for approval.
func homeApprovals(p Portal, sess *session, out *PortalAccount) error {
	list, err := p.PortalApprovals(sess.key, codedSince(sess))
	switch {
	case errors.Is(err, api.ErrNotFound):
		return nil
	case err != nil:
		return err
	}
	if n := len(list.Requests); list.Asks || n > 0 {
		out.Approvals = &n
	}
	for i := range list.Windows {
		out.ApprovalsAhead = append(out.ApprovalsAhead, list.Windows[i].Title)
	}
	return nil
}

func (s *Server) handleApprovals(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out := p.Approvals()
	if out == nil {
		out = []api.Approval{}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, out)
}

func (s *Server) handleApprovalCancel(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	a, err := p.ApprovalCancel(c.params["id"])
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionApprovalCancel, a.Account)
	w.WriteHeader(http.StatusNoContent)
}
