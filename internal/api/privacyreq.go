package api

// This file: the data requests of people (SPEC §27.4) and the log of
// actions with personal data (SPEC §27.6) under /v1/privacy.

import (
	"net/http"
	"strconv"
	"strings"

	"aldap/internal/privacy"
)

// Bounds of the log pages.
const (
	defaultLogLimit = 50
	maxLogLimit     = 500
)

// PrivacyLog is a page of the log of actions with personal data of one
// person, the newest entries first.
type PrivacyLog struct {
	Account string             `json:"account"`
	Total   int                `json:"total"`
	Entries []privacy.LogEntry `json:"entries"`
}

// DataRequest is a data request as an administrator sees it.
type DataRequest struct {
	privacy.Request
	// Name is the display name of the person while the account is in a
	// copy of the directory or in the own directory.
	Name string `json:"name,omitempty"`
	// DirID is the entryUUID of the user of the own directory
	// (server.mode = standalone).
	DirID string `json:"dir_id,omitempty"`
}

// DataRequests lists the requests of one state with the count of both.
type DataRequests struct {
	Items  []DataRequest `json:"items"`
	Open   int           `json:"open"`
	Closed int           `json:"closed"`
}

// DataRequestNew registers a written request.
type DataRequestNew struct {
	// Account names the person: the user name, also of an account without
	// access.
	Account string `json:"account"`
	Type    string `json:"type"`
	// Note tells how the request came (required).
	Note string `json:"note"`
	// Received is the date of receipt (YYYY-MM-DD, not later than today);
	// empty is today.
	Received string `json:"received,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

// DataRequestClose closes a request.
type DataRequestClose struct {
	Outcome string `json:"outcome"`
	Answer  string `json:"answer,omitempty"`
}

// DataCopyForm forms the copy of data of a request for a copy.
type DataCopyForm struct {
	// Lang is the language of the copy: en or uk.
	Lang string `json:"lang"`
}

// Request states of the list.
const (
	RequestsOpen   = "open"
	RequestsClosed = "closed"
)

func (s *Server) handleDataRequests(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	state := r.URL.Query().Get("state")
	if state == "" {
		state = RequestsOpen
	}
	if state != RequestsOpen && state != RequestsClosed {
		writeError(w, http.StatusBadRequest, "bad_request", "state is open or closed")
		return
	}
	out, err := p.DataRequests(r.Context(), state)
	if err != nil {
		privacyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDataRequest(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, err := p.DataRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		privacyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDataRequestNew(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	var in DataRequestNew
	if !decodeJSON(w, r, &in, false) {
		return
	}
	out, err := p.RegisterRequest(r.Context(), in, c.token)
	if err != nil {
		privacyError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleDataRequestClose(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	var in DataRequestClose
	if !decodeJSON(w, r, &in, false) {
		return
	}
	out, err := p.CloseRequest(r.Context(), r.PathValue("id"), in, c.token)
	if err != nil {
		privacyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDataCopyForm(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	var in DataCopyForm
	if !decodeJSON(w, r, &in, false) {
		return
	}
	out, err := p.FormCopy(r.Context(), r.PathValue("id"), in.Lang, c.token)
	if err != nil {
		privacyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleDataCopyFile answers the kept copy of a written request as an
// HTML file to save, never to show.
func (s *Server) handleDataCopyFile(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, err := p.CopyFile(r.Context(), r.PathValue("id"), c.token)
	if err != nil {
		privacyError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="copy-of-data.html"`)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out) //nolint:errcheck,gosec // an attachment with nosniff (api.go) and a sandbox policy; the client went away
}

// handlePrivacyLog returns a page of the log of one person; the log exists
// with any [store], proxy mode included (views of the user card only).
func (s *Server) handlePrivacyLog(w http.ResponseWriter, r *http.Request, _ *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	account := strings.TrimSpace(q.Get("account"))
	if account == "" || len(account) > maxAccountLen {
		writeError(w, http.StatusBadRequest, "bad_request", "account is required (at most 512 bytes)")
		return
	}
	offset, limit := 0, defaultLogLimit
	for name, dst := range map[string]*int{"offset": &offset, "limit": &limit} {
		if raw := q.Get(name); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 || (name == "limit" && (n < 1 || n > maxLogLimit)) {
				writeError(w, http.StatusBadRequest, "bad_request", "offset is 0 or more; limit is 1-500")
				return
			}
			*dst = n
		}
	}
	out, err := v.UserLog(r.Context(), account, offset, limit)
	if err != nil {
		privacyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
