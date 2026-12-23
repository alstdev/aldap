package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"aldap/internal/config"
)

// Kinds of a request of the admin console for a permission of the server
// (SPEC §33.4).
const (
	// RequestSession asks for level 3 for the session that asks.
	RequestSession = "session"
	// RequestChange asks to apply the draft of the account that asks,
	// exactly as the core shows its difference (SPEC §33.5).
	RequestChange = "change"
)

// States of a request of the admin console.
const (
	RequestPending  = "pending"
	RequestApproved = "approved"
	RequestRejected = "rejected"
	// RequestInvalid is a request of the kind change whose draft or keys
	// in force changed since it was made: it can no longer be approved.
	RequestInvalid = "invalid"
)

// Why a request of the kind change cannot be approved as it is.
const (
	// ProblemDraftChanged: the draft, or a value in force of one of its
	// keys, changed since the request was made.
	ProblemDraftChanged = "draft_changed"
	// ProblemDraftInvalid: the configuration with the draft on top fails
	// the checks of aldap check.
	ProblemDraftInvalid = "draft_invalid"
	// ProblemReadOnly: console_read_only is set in the file.
	ProblemReadOnly = "read_only"
	// ProblemNoStore: the store is closed or locked.
	ProblemNoStore = "no_store"
)

// Values of ChangeEntry.Secret.
const (
	// SecretSet: the secret had no value and gets one.
	SecretSet = "set"
	// SecretReplaced: the secret had a value and gets another one.
	SecretReplaced = "replaced"
)

// ChangeEntry is one key of the difference of a request of the kind
// change, as the core makes it: the value in force and the value after.
// A secret shows neither: only whether it is set or replaced.
type ChangeEntry struct {
	Key string `json:"key"`
	// From is the JSON text of the value in force; empty for a secret.
	From string `json:"from,omitempty"`
	// To is the JSON text of the value after; empty for a secret.
	To string `json:"to,omitempty"`
	// Origin is where the value in force comes from: file, environment,
	// console or "" for a default.
	Origin string `json:"origin,omitempty"`
	// Remove marks a key returned to the value of the file.
	Remove bool `json:"remove,omitempty"`
	// Secret is SecretSet or SecretReplaced for a secret.
	Secret string `json:"secret,omitempty"`
	// Secrets marks a value with secrets inside, such as an array of
	// tables: they show as ***.
	Secrets  bool `json:"secrets,omitempty"`
	Critical bool `json:"critical,omitempty"`
	Restart  bool `json:"restart,omitempty"`
	// Items are the items of a list that differ, a replaced secret named;
	// a list without them changes only its order.
	Items []config.ItemDiff `json:"items,omitempty"`
}

// ChangeDiff is the difference a request of the kind change applies.
type ChangeDiff struct {
	Changes []ChangeEntry `json:"changes"`
	// Critical counts the critical changes.
	Critical int `json:"critical"`
	// Problem is why the request cannot be approved: one of Problem*;
	// empty when it can.
	Problem string `json:"problem,omitempty"`
	// Errors are the findings of the checks for ProblemDraftInvalid.
	Errors []string `json:"errors,omitempty"`
}

// ServerRequest is a request of the admin console for a permission of
// the server, as the IPC socket shows it (SPEC §33.4).
type ServerRequest struct {
	// Code is the full code; the list gives Prefix only.
	Code string `json:"code,omitempty"`
	// Prefix is the first two characters of the code.
	Prefix string `json:"prefix"`
	Kind   string `json:"kind"`
	// State is pending, approved, rejected or, for the kind change,
	// invalid.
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
	// Diff is the difference of a request of the kind change; only one
	// request shown by its full code has it.
	Diff *ChangeDiff `json:"diff,omitempty"`
	// Applied are the keys an approved request of the kind change
	// changed; Restart those of them that apply after a restart.
	Applied []string `json:"applied,omitempty"`
	Restart []string `json:"restart,omitempty"`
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
	// ApproveRequest approves the request of the full code: a request of
	// the kind session for d (0 = permit_max; d beyond permit_max is
	// ErrBadRequest); a request of the kind change applies its draft
	// exactly as ServerRequest shows it, and d must be 0.
	ApproveRequest(ctx context.Context, code string, d time.Duration, by string) (ServerRequest, error)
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

// ErrSessionEnded refuses to apply the change of a session that no longer
// proves the key of its browser or whose account lost the role admin.
var ErrSessionEnded = errors.New("the session that asked is no longer confirmed: its browser stopped answering or its account lost the role admin; ask again in the admin console")

// requestError maps the errors of ServerRequests to HTTP answers.
func requestError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrAnswered) {
		writeError(w, http.StatusConflict, "answered", err.Error())
		return
	}
	if errors.Is(err, ErrSessionEnded) {
		writeError(w, http.StatusConflict, "session_ended", err.Error())
		return
	}
	draftError(w, err)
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
	out, err := rq.ApproveRequest(r.Context(), r.PathValue("code"), d, c.token)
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
