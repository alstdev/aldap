package api

// This file: the journal of data breaches (SPEC §27.10), the register of
// processing (SPEC §27.7) and the compliance page (SPEC §27.8) under
// /v1/privacy.

import (
	"errors"
	"net/http"

	"aldap/internal/privacy"
)

// Breaches lists the journal, the latest learned first.
type Breaches struct {
	Items []privacy.Breach `json:"items"`
}

// BreachPatch changes a breach: a field left out keeps its value. Summary
// closes an open breach with this summary after the changes.
type BreachPatch struct {
	privacy.BreachEdit
	Summary *string `json:"summary,omitempty"`
}

// Compliance is the compliance page: its items in their order.
type Compliance struct {
	Items []privacy.ComplianceItem `json:"items"`
}

func (s *Server) handleBreaches(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, err := p.Breaches(r.Context())
	if err != nil {
		breachError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleBreachNew(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	var in privacy.BreachFacts
	if !decodeJSON(w, r, &in, false) {
		return
	}
	out, err := p.CreateBreach(r.Context(), in, c.token)
	if err != nil {
		breachError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleBreach(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, err := p.Breach(r.Context(), r.PathValue("id"))
	if err != nil {
		breachError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleBreachPatch(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	var in BreachPatch
	if !decodeJSON(w, r, &in, false) {
		return
	}
	out, err := p.PatchBreach(r.Context(), r.PathValue("id"), in, c.token)
	if err != nil {
		breachError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	lang := r.URL.Query().Get("lang")
	if lang == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "give lang: en or uk")
		return
	}
	out, err := p.Register(r.Context(), lang, c.token)
	if err != nil {
		breachError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="register-`+lang+`.md"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out) //nolint:errcheck,gosec // Markdown with nosniff (api.go), not a page; the client went away
}

func (s *Server) handleCompliance(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, err := p.Compliance(r.Context())
	if err != nil {
		breachError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleBackupMark(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, err := p.MarkBackup(r.Context(), c.token)
	if err != nil {
		breachError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func breachError(w http.ResponseWriter, err error) {
	if errors.Is(err, privacy.ErrBreachClosed) {
		writeError(w, http.StatusConflict, "breach_closed", "the breach is closed already")
		return
	}
	privacyError(w, err)
}
