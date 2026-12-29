package api

// This file: the calls of a trusted system (SPEC §36.3, §36.7): a system
// of the organization that shows people their requests to confirm sign-ins
// and passes their answers on. It names a person the way its token says
// (identify_by) and is told only what the token lists (fields). The scope
// admin and the IPC socket open none of these calls: an answer an
// administrator gives for a person would go around the second factor.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aldap/internal/approve"
)

// Scopes of a trusted system.
const (
	ScopeApprovalsRead   = "approvals:read"
	ScopeApprovalsDecide = "approvals:decide"
)

// maxApprovalWait is the longest wait of GET /v1/approvals.
const maxApprovalWait = 30

// Errors of the calls of a trusted system.
var (
	// ErrNotPerson refuses an answer for another person than the one of the
	// request, and a person the system cannot name.
	ErrNotPerson = errors.New("the person is not the one of the request")
	// ErrNotTaken refuses an answer to an application that does not name
	// the system in approve_by.
	ErrNotTaken = errors.New("the application takes no answers from this system")
	// ErrApprovalsPaused refuses to open sign-in ahead while the approvals
	// of the account are paused.
	ErrApprovalsPaused = errors.New("the approvals of the account are paused")
	// ErrPairingCode refuses a code: unknown, used, expired or made for
	// another system.
	ErrPairingCode = errors.New("the code does not work")
	// ErrNoPairing refuses a code from a system that does not connect
	// people with one.
	ErrNoPairing = errors.New("the token has no identify_by = \"pairing\"")
)

// SystemPerson is a person as a trusted system knows them.
type SystemPerson struct {
	// Person names the person: the constant identifier of the account, the
	// account name or the mail address, as identify_by of the token says.
	Person string `json:"person"`
	// Login, Name and Mail come only when fields of the token lists them.
	Login string `json:"login,omitempty"`
	Name  string `json:"name,omitempty"`
	Mail  string `json:"mail,omitempty"`
}

// SystemApproval is a request to confirm a sign-in as a trusted system sees
// it.
type SystemApproval struct {
	ID string `json:"id"`
	SystemPerson
	// Profile is the application, Title its name for people.
	Profile string `json:"profile"`
	Title   string `json:"title"`
	// ClientIP is the address the sign-in came from: that of the server of
	// the application where people sign in on it.
	ClientIP  string    `json:"client_ip"`
	Requested time.Time `json:"requested"`
	Expires   time.Time `json:"expires"`
	// Decide: the application takes the answer from this system. Without it
	// the system only tells the person about the request.
	Decide bool `json:"decide"`
}

// SystemAnswerRequest answers a request for a person.
type SystemAnswerRequest struct {
	Person string `json:"person"`
	// NotMe is a denial with an alarm: the person did not sign in.
	NotMe bool `json:"not_me,omitempty"`
}

// SystemWindowRequest opens or closes sign-in ahead to the application
// profile (SPEC §36.5) for a person.
type SystemWindowRequest struct {
	Profile string `json:"profile"`
	Person  string `json:"person"`
	Open    bool   `json:"open"`
}

// SystemWindow is sign-in a person opened ahead.
type SystemWindow struct {
	Profile string    `json:"profile"`
	Title   string    `json:"title"`
	Person  string    `json:"person"`
	Until   time.Time `json:"until"`
}

// PairingRequest connects the system to the account whose person got the
// code on the user page.
type PairingRequest struct {
	Code string `json:"code"`
}

// TrustedSystems serve the trusted system named by its token.
type TrustedSystems interface {
	// ApprovalsChanged returns a channel closed when the requests that wait
	// change next.
	ApprovalsChanged() <-chan struct{}
	// SystemApprovals lists the requests of the people the system can name,
	// oldest first.
	SystemApprovals(system string) ([]SystemApproval, error)
	// SystemAnswer answers the request id for person: ErrNotFound when it
	// does not wait, ErrNotTaken, ErrNotPerson.
	SystemAnswer(system, id, person string, d approve.Decision) error
	// SystemWindow opens sign-in ahead to an application for person or
	// closes it: ErrNotFound for an application without it and for a
	// window that is not open, ErrNotTaken, ErrNotPerson,
	// ErrApprovalsPaused.
	SystemWindow(system, profile, person string, open bool) (SystemWindow, error)
	// SystemPair connects the system to the person who got the code:
	// ErrPairingCode, ErrNoPairing.
	SystemPair(system, code string) (SystemPerson, error)
}

// systemErrors are the answers to the errors of TrustedSystems.
var systemErrors = []struct {
	err    error
	status int
	code   string
}{
	{ErrNotPerson, http.StatusForbidden, "wrong_person"},
	{ErrNotTaken, http.StatusForbidden, "application_refuses"},
	{ErrPairingCode, http.StatusForbidden, "invalid_code"},
	{ErrNoPairing, http.StatusConflict, "no_pairing"},
	{ErrApprovalsPaused, http.StatusConflict, "approvals_paused"},
}

func systemError(w http.ResponseWriter, err error) {
	for _, e := range systemErrors {
		if errors.Is(err, e.err) {
			writeError(w, e.status, e.code, e.err.Error())
			return
		}
	}
	vaultError(w, err)
}

// system returns the approvals and the trusted system of the call; it
// refuses the IPC socket and a token with admin, which are of an
// administrator.
func (s *Server) system(w http.ResponseWriter, c *call) (Approvals, bool) {
	if c.system == "" {
		writeError(w, http.StatusForbidden, "system_only", "this call is for the token of a trusted system")
		return nil, false
	}
	return s.approvals(w)
}

func (s *Server) handleSystemApprove(w http.ResponseWriter, r *http.Request, c *call) {
	s.systemAnswer(w, r, c, approve.Approved)
}

func (s *Server) handleSystemDeny(w http.ResponseWriter, r *http.Request, c *call) {
	s.systemAnswer(w, r, c, approve.Denied)
}

func (s *Server) systemAnswer(w http.ResponseWriter, r *http.Request, c *call, d approve.Decision) {
	a, ok := s.system(w, c)
	if !ok {
		return
	}
	var req SystemAnswerRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	switch {
	case req.Person == "":
		writeError(w, http.StatusBadRequest, "bad_request", "person is required")
		return
	case req.NotMe && d == approve.Approved:
		writeError(w, http.StatusBadRequest, "bad_request", "not_me goes with deny only")
		return
	case req.NotMe:
		d = approve.NotMe
	}
	if err := a.SystemAnswer(c.system, r.PathValue("id"), req.Person, d); err != nil {
		systemError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSystemWindow(w http.ResponseWriter, r *http.Request, c *call) {
	a, ok := s.system(w, c)
	if !ok {
		return
	}
	var req SystemWindowRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	if req.Person == "" || req.Profile == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "profile and person are required")
		return
	}
	out, err := a.SystemWindow(c.system, req.Profile, req.Person, req.Open)
	switch {
	case err != nil:
		systemError(w, err)
	case req.Open:
		writeJSON(w, http.StatusOK, out)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handlePairing(w http.ResponseWriter, r *http.Request, c *call) {
	a, ok := s.system(w, c)
	if !ok {
		return
	}
	var req PairingRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	if req.Code == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "code is required")
		return
	}
	out, err := a.SystemPair(c.system, req.Code)
	if err != nil {
		systemError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// approvalWait reads ?wait= in seconds.
func approvalWait(r *http.Request) (time.Duration, bool) {
	v := r.URL.Query().Get("wait")
	if v == "" {
		return 0, true
	}
	n, err := strconv.Atoi(v)
	return time.Duration(n) * time.Second, err == nil && n >= 0 && n <= maxApprovalWait
}

// handleApprovals lists the requests that wait: with the scope admin and on
// the IPC socket as an administrator sees them, to a trusted system those of
// the people it can name. With ?wait= the answer comes when there is
// something new: a list other than the one of If-None-Match, or without the
// header a list that is not empty.
func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request, c *call) {
	a, ok := s.approvals(w)
	if !ok {
		return
	}
	wait, ok := approvalWait(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "wait must be a number of seconds from 0 to "+strconv.Itoa(maxApprovalWait))
		return
	}
	if wait > 0 {
		if n := s.streams.Add(1); n > s.maxStreams.Load() {
			s.streams.Add(-1)
			writeError(w, http.StatusServiceUnavailable, "too_many_streams", "too many open streams")
			return
		}
		defer s.streams.Add(-1)
	}
	known := strings.TrimPrefix(r.Header.Get("If-None-Match"), "W/")
	over := time.NewTimer(wait)
	defer over.Stop()
	for ended := wait == 0; ; {
		// The token is asked before every list: while the call waits, its
		// place, its scope or the token itself may be taken away.
		if !s.stillOpens(w, r, c) {
			return
		}
		changed := a.ApprovalsChanged()
		body, n, err := approvalList(a, c.system)
		if err != nil {
			systemError(w, err)
			return
		}
		if s.auth.Load() != c.auth {
			continue
		}
		sum := sha256.Sum256(body)
		tag := `"` + hex.EncodeToString(sum[:16]) + `"`
		switch {
		case known == tag && ended:
			w.Header().Set("ETag", tag)
			w.WriteHeader(http.StatusNotModified)
			return
		case known != tag && (known != "" || n > 0) || ended:
			w.Header().Set("ETag", tag)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body) //nolint:errcheck // the client is gone
			return
		}
		select {
		case <-changed:
		case <-c.auth.replaced:
		case <-over.C:
			ended = true
		case <-s.ctx.Done():
			ended = true
		case <-r.Context().Done():
			return
		}
	}
}

// approvalList is the body of GET /v1/approvals and the number of requests
// in it; system is empty for an administrator.
func approvalList(a Approvals, system string) ([]byte, int, error) {
	var list any
	n := 0
	if system == "" {
		reqs := a.Approvals()
		if reqs == nil {
			reqs = []Approval{}
		}
		list, n = reqs, len(reqs)
	} else {
		reqs, err := a.SystemApprovals(system)
		if err != nil {
			return nil, 0, err
		}
		if reqs == nil {
			reqs = []SystemApproval{}
		}
		list, n = reqs, len(reqs)
	}
	body, err := json.Marshal(list)
	return append(body, '\n'), n, err
}
