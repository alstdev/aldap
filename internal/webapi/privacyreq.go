package webapi

// This file: the data requests of people (SPEC §27.4) in the console and
// on the user page, the block «Changes of your data» (SPEC §27.11) and the
// section «Log of actions with personal data» of the user card (SPEC
// §27.6).

import (
	"net/http"
	"strconv"
	"time"

	"aldap/internal/api"
)

// Actions of admin_action of the requests; the target is the request id,
// never the person.
const (
	ActionRequestRegister = "request_register"
	ActionRequestClose    = "request_close"
	ActionCopyForm        = "copy_form"
	ActionCopyDownload    = "copy_download"
)

// LogPageSize is the number of entries of a page of the log on the card.
const LogPageSize = 5

// PortalRequest is a data request as the person sees it: no note and no
// name of an employee.
type PortalRequest struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Source string `json:"source"`
	// Comment is the text the person wrote; empty for a written request.
	Comment string    `json:"comment,omitempty"`
	Created time.Time `json:"created"`
	// Due is the date by which the answer appears (YYYY-MM-DD).
	Due     string     `json:"due"`
	Closed  *time.Time `json:"closed,omitempty"`
	Outcome string     `json:"outcome,omitempty"`
	Answer  string     `json:"answer,omitempty"`
	Seen    bool       `json:"seen"`
	// Contact is privacy.contact, given with one request only.
	Contact string `json:"contact,omitempty"`
	// Copy is the state of the copy of a request for a copy sent on the
	// user page (privacy.CopyReady, CopyDownloaded, CopyExpired);
	// CopyUntil is when a ready copy is deleted.
	Copy      string     `json:"copy,omitempty"`
	CopyUntil *time.Time `json:"copy_until,omitempty"`
}

// DataChange is a row of «Changes of your data»: the day and the kind
// (change, delete or restrict), nothing else.
type DataChange struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"`
}

// PortalPrivacy is what the account page shows of personal data.
type PortalPrivacy struct {
	Requests []PortalRequest `json:"requests"`
	// Answered tells that an answer waits to be opened.
	Answered bool `json:"answered"`
	// Changes are the changes of the data of the person in the last
	// ChangeDays days, the newest first.
	Changes    []DataChange `json:"changes"`
	ChangeDays int          `json:"change_days"`
}

// PortalRequestNew sends a request from the user page; Lang is the
// language of the page.
type PortalRequestNew struct {
	Type    string `json:"type"`
	Comment string `json:"comment,omitempty"`
	Lang    string `json:"lang,omitempty"`
}

// CopyFormRequest forms the copy of data in the console; the code is a
// fresh 2FA code (SPEC §27.3).
type CopyFormRequest struct {
	Lang string `json:"lang"`
	Code string `json:"code"`
}

// CopyFileRequest downloads the copy of a written request in the console
// with a fresh 2FA code.
type CopyFileRequest struct {
	Code string `json:"code"`
}

// PortalCopyRequest downloads the copy on the user page: the password of
// the person and the 2FA code when connected.
type PortalCopyRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

// RequestCloseRequest closes a request in the console.
type RequestCloseRequest = api.DataRequestClose

// RequestNewRequest registers a written request in the console.
type RequestNewRequest = api.DataRequestNew

func (s *Server) handleRequests(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	state := r.URL.Query().Get("state")
	if state == "" {
		state = api.RequestsOpen
	}
	if state != api.RequestsOpen && state != api.RequestsClosed {
		writeError(w, http.StatusBadRequest, "bad_request", "state is open or closed")
		return
	}
	out, err := p.DataRequests(r.Context(), state)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleRequest(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.DataRequest(r.Context(), c.params["id"])
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleRequestRegister(w http.ResponseWriter, r *http.Request, c *call) {
	var req RequestNewRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.RegisterRequest(r.Context(), req, c.sess.account)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	s.action(c, ActionRequestRegister, out.ID)
	writeJSONStatus(w, http.StatusCreated, out)
}

func (s *Server) handleRequestClose(w http.ResponseWriter, r *http.Request, c *call) {
	var req RequestCloseRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.CloseRequest(r.Context(), c.params["id"], req, c.sess.account)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	s.action(c, ActionRequestClose, out.ID)
	writeJSON(w, out)
}

// handleUserLog returns a page of the log of actions with personal data of
// an account (?page=, from 1); the log exists with any [store], proxy mode
// included.
func (s *Server) handleUserLog(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	page := 1
	if raw := r.URL.Query().Get("page"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1_000_000 {
			writeError(w, http.StatusBadRequest, "bad_request", "page is a number from 1")
			return
		}
		page = n
	}
	out, err := p.UserLog(r.Context(), c.params["account"], (page-1)*LogPageSize, LogPageSize)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSON(w, out)
}

// handleLogSeals returns the state of the seals of the log of actions with
// personal data and its last check (SPEC §42.4).
func (s *Server) handleLogSeals(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.PrivacyLogState(r.Context())
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}

// handleLogVerify checks that log now.
func (s *Server) handleLogVerify(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	longCall(w, s.o.Now())
	out, err := p.VerifyPrivacyLog(r.Context())
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionLogVerify, "")
	writeJSON(w, out)
}

// handlePortalRequest returns a request of the person; an answer it opens
// is marked as seen. The request of another account is not found.
func (s *Server) handlePortalRequest(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.PortalRequest(r.Context(), c.sess.key, c.params["id"])
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handlePortalRequestNew(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalRequestNew
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.PortalRequestCreate(r.Context(), c.sess.key, c.sess.account, req)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, out)
}

func (s *Server) handleCopyForm(w http.ResponseWriter, r *http.Request, c *call) {
	var req CopyFormRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	if !s.checkCode(w, c, req.Code, s.o.Now()) {
		writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
		return
	}
	out, err := p.FormCopy(r.Context(), c.params["id"], req.Lang, c.sess.account)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	s.action(c, ActionCopyForm, out.ID)
	writeJSON(w, out)
}

// handleCopyFile answers the copy of a written request: an HTML file to
// save, never to show.
func (s *Server) handleCopyFile(w http.ResponseWriter, r *http.Request, c *call) {
	var req CopyFileRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	if !s.checkCode(w, c, req.Code, s.o.Now()) {
		writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
		return
	}
	out, err := p.CopyFile(r.Context(), c.params["id"], c.sess.account)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	s.action(c, ActionCopyDownload, c.params["id"])
	writeCopy(w, out)
}

// handlePortalCopy hands the person the copy of a request once, after the
// password and the 2FA code (SPEC §27.3); a wrong one counts like a
// failed sign-in.
func (s *Server) handlePortalCopy(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalCopyRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	var out []byte
	ok = s.userStep(w, c, true, func(Portal) error {
		var err error
		out, err = p.PortalCopy(r.Context(), c.sess.key, c.params["id"], bounded(req.Password), req.Code)
		return err
	})
	if ok {
		writeCopy(w, out)
	}
}

// writeCopy writes a copy of data as an attachment.
func writeCopy(w http.ResponseWriter, out []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="copy-of-data.html"`)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out) //nolint:errcheck // an attachment under a sandbox policy; the client went away
}
