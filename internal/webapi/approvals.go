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

// ApprovalDigest is what the browser signs of an answer: the answer and
// the request.
func ApprovalDigest(answer, id string) string { return answer + ":" + id }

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
}

// PortalApprovals are the requests of the person that wait.
type PortalApprovals struct {
	// Coded: the session passed the 2FA code in force, so it may answer.
	// Without it nothing of the requests is told.
	Coded    bool             `json:"coded"`
	Requests []PortalApproval `json:"requests"`
	// PausedUntil is the end of a pause of the approvals of the account;
	// absent without one.
	PausedUntil *time.Time `json:"paused_until,omitempty"`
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
	since := codedSince(c.sess)
	if since.IsZero() {
		s.codeNeeded(w)
		return
	}
	if !s.checkPageAction(w, c, SignApproval, ApprovalDigest(req.Answer, req.ID), req.ActionProof) {
		return
	}
	p, ok := s.portal(w)
	if !ok {
		return
	}
	switch err := p.PortalAnswer(c.sess.key, req.ID, d, since); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrApprovalGone):
		writeError(w, http.StatusConflict, "approval_gone", ErrApprovalGone.Error())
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

// approvalsWaiting is what the home page tells of the requests: how many
// wait; nil when no application of the person asks for approval.
func approvalsWaiting(p Portal, sess *session) (*int, error) {
	list, err := p.PortalApprovals(sess.key, codedSince(sess))
	switch {
	case errors.Is(err, api.ErrNotFound):
		return nil, nil //nolint:nilnil // nil is an answer: the page has no such section
	case err != nil:
		return nil, err
	}
	n := len(list.Requests)
	return &n, nil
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
