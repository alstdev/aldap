package api

// This file: the requests of people to confirm their own sign-ins (SPEC
// §36.3). An administrator sees the ones that wait and cancels them; the
// API has no call that approves one with the scope admin or on the IPC
// socket: that would go around the second factor of the person.

import (
	"net/http"
	"time"
)

// Approval is a request to confirm a sign-in that waits.
type Approval struct {
	ID      string `json:"id"`
	Account string `json:"account"`
	// Profile is the application, ClientIP the address the sign-in came
	// from.
	Profile   string    `json:"profile"`
	ClientIP  string    `json:"client_ip"`
	Requested time.Time `json:"requested"`
	// Expires is when the sign-in is refused without an answer.
	Expires time.Time `json:"expires"`
}

// Approvals lists and cancels the requests that wait.
type Approvals interface {
	// Approvals returns the requests that wait, oldest first.
	Approvals() []Approval
	// ApprovalCancel ends the request id, so the sign-in is refused, and
	// returns it; ErrNotFound when it does not wait.
	ApprovalCancel(id string) (Approval, error)
}

func (s *Server) approvals(w http.ResponseWriter) (Approvals, bool) {
	if s.o.Approvals == nil {
		writeError(w, http.StatusNotFound, "no_store", ErrNoStore.Error())
		return nil, false
	}
	return s.o.Approvals, true
}

func (s *Server) handleApprovals(w http.ResponseWriter, _ *http.Request, _ *call) {
	a, ok := s.approvals(w)
	if !ok {
		return
	}
	out := a.Approvals()
	if out == nil {
		out = []Approval{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleApprovalCancel(w http.ResponseWriter, r *http.Request, _ *call) {
	a, ok := s.approvals(w)
	if !ok {
		return
	}
	if _, err := a.ApprovalCancel(r.PathValue("id")); err != nil {
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
