package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Kinds of a request of the admin console for a permission of the server
// (SPEC §33.4).
const (
	// RequestSession asks for level 3 for the session that asks.
	RequestSession = "session"
)

// States of a request of the admin console.
const (
	RequestPending  = "pending"
	RequestApproved = "approved"
	RequestRejected = "rejected"
)

// ServerRequest is a request of the admin console for a permission of
// the server, as the IPC socket shows it (SPEC §33.4).
type ServerRequest struct {
	// Code is the full code; the list gives Prefix only.
	Code string `json:"code,omitempty"`
	// Prefix is the first two characters of the code.
	Prefix string `json:"prefix"`
	Kind   string `json:"kind"`
	// State is pending, approved or rejected.
	State    string `json:"state"`
	Account  string `json:"account"`
	Role     string `json:"role"`
	ClientIP string `json:"client_ip"`
	// SignedIn is when the session that asks signed in.
	SignedIn time.Time `json:"signed_in"`
	Created  time.Time `json:"created"`
	// Expires is when a request without an answer disappears.
	Expires time.Time `json:"expires"`
	// Until is when the permission ends, once approved.
	Until *time.Time `json:"until,omitempty"`
}

// ApproveRequest is the body of POST /v1/requests/{code}/approve.
type ApproveRequest struct {
	// For is how long the permission lasts: a duration up to
	// [web.admin] permit_max ("" = permit_max).
	For string `json:"for,omitempty"`
}

// RevokedPermits is the answer of POST /v1/requests/revoke-all.
type RevokedPermits struct {
	// Revoked counts the permissions and the requests without an answer
	// that ended.
	Revoked int `json:"revoked"`
}

// ServerRequests answers the requests of the admin console on the IPC
// socket only: no token, admin included, opens these calls (SPEC §33.4).
type ServerRequests interface {
	// ServerRequests lists the requests without an answer and the
	// permissions in force, without full codes.
	ServerRequests() []ServerRequest
	// ServerRequest shows one request by its full code.
	ServerRequest(code string) (ServerRequest, error)
	// ApproveRequest approves the request of the full code for d (0 =
	// permit_max); d beyond permit_max is ErrBadRequest.
	ApproveRequest(code string, d time.Duration, by string) (ServerRequest, error)
	// RejectRequest refuses a request without an answer.
	RejectRequest(code, by string) error
	// RevokePermit ends the permission of an approved request.
	RevokePermit(code, by string) error
	// RevokeAll ends every permission and every request without an
	// answer and returns how many.
	RevokeAll(by string) int
}

// ErrAnswered refuses an answer to a request that has one already.
var ErrAnswered = errors.New("the request has an answer already")

// requestError maps the errors of ServerRequests to HTTP answers.
func requestError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrAnswered) {
		writeError(w, http.StatusConflict, "answered", err.Error())
		return
	}
	vaultError(w, err)
}

func (s *Server) requests(w http.ResponseWriter) (ServerRequests, bool) {
	if s.o.Requests == nil {
		writeError(w, http.StatusNotFound, "not_found", "the admin console is not configured")
		return nil, false
	}
	return s.o.Requests, true
}

func (s *Server) handleRequests(w http.ResponseWriter, _ *http.Request, _ *call) {
	rq, ok := s.requests(w)
	if !ok {
		return
	}
	out := rq.ServerRequests()
	if out == nil {
		out = []ServerRequest{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRequest(w http.ResponseWriter, r *http.Request, _ *call) {
	rq, ok := s.requests(w)
	if !ok {
		return
	}
	out, err := rq.ServerRequest(r.PathValue("code"))
	if err != nil {
		requestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRequestApprove(w http.ResponseWriter, r *http.Request, c *call) {
	rq, ok := s.requests(w)
	if !ok {
		return
	}
	var req ApproveRequest
	if !decodeJSON(w, r, &req, true) {
		return
	}
	var d time.Duration
	if f := strings.TrimSpace(req.For); f != "" {
		v, err := time.ParseDuration(f)
		if err != nil || v < time.Minute {
			requestError(w, fmt.Errorf("%w: for must be a duration of at least 1m, up to [web.admin] permit_max", ErrBadRequest))
			return
		}
		d = v
	}
	out, err := rq.ApproveRequest(r.PathValue("code"), d, c.token)
	if err != nil {
		requestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRequestReject(w http.ResponseWriter, r *http.Request, c *call) {
	rq, ok := s.requests(w)
	if !ok {
		return
	}
	if err := rq.RejectRequest(r.PathValue("code"), c.token); err != nil {
		requestError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRequestRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	rq, ok := s.requests(w)
	if !ok {
		return
	}
	if err := rq.RevokePermit(r.PathValue("code"), c.token); err != nil {
		requestError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRequestRevokeAll(w http.ResponseWriter, _ *http.Request, c *call) {
	rq, ok := s.requests(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, RevokedPermits{Revoked: rq.RevokeAll(c.token)})
}
