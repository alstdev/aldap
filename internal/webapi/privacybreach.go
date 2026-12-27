package webapi

// This file: the journal of data breaches (SPEC §27.10), the register of
// processing (SPEC §27.7) and the compliance page (SPEC §27.8) in the
// console.

import (
	"net/http"

	"aldap/internal/api"
	"aldap/internal/privacy"
)

// Actions of admin_action of breaches, the register and the compliance
// page; the target of a breach is its id, never its content.
const (
	ActionBreachCreate   = "breach_create"
	ActionBreachUpdate   = "breach_update"
	ActionBreachClose    = "breach_close"
	ActionRegisterExport = "register_export"
	ActionBackupMark     = "backup_mark"
	// ActionLogVerify: the log of actions with personal data was checked
	// (SPEC §42.4).
	ActionLogVerify = "log_verify"
)

// BreachCloseRequest closes a breach with a summary, which is required.
type BreachCloseRequest struct {
	Summary string `json:"summary"`
}

// RegisterRequest exports the register of processing in a language with a
// fresh 2FA code.
type RegisterRequest struct {
	Lang string `json:"lang"`
	Code string `json:"code"`
}

func (s *Server) handleBreaches(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.Breaches(r.Context())
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleBreachCreate(w http.ResponseWriter, r *http.Request, c *call) {
	var req privacy.BreachFacts
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.CreateBreach(r.Context(), req, c.sess.account)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	s.action(c, ActionBreachCreate, out.ID)
	writeJSON(w, out)
}

func (s *Server) handleBreach(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.Breach(r.Context(), c.params["id"])
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleBreachUpdate(w http.ResponseWriter, r *http.Request, c *call) {
	var req privacy.BreachEdit
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.PatchBreach(r.Context(), c.params["id"], api.BreachPatch{BreachEdit: req}, c.sess.account)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	s.action(c, ActionBreachUpdate, out.ID)
	writeJSON(w, out)
}

func (s *Server) handleBreachClose(w http.ResponseWriter, r *http.Request, c *call) {
	var req BreachCloseRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.PatchBreach(r.Context(), c.params["id"], api.BreachPatch{Summary: &req.Summary}, c.sess.account)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	s.action(c, ActionBreachClose, out.ID)
	writeJSON(w, out)
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request, c *call) {
	var req RegisterRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	if req.Lang != privacy.LangEN && req.Lang != privacy.LangUK {
		writeError(w, http.StatusBadRequest, "bad_request", "lang is en or uk")
		return
	}
	if !s.checkCode(w, c, req.Code, s.o.Now()) {
		writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
		return
	}
	out, err := p.Register(r.Context(), req.Lang, c.sess.account)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	s.action(c, ActionRegisterExport, req.Lang)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="register-`+req.Lang+`.md"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out) //nolint:errcheck // the client went away
}

func (s *Server) handleCompliance(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.Compliance(r.Context())
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleRecipients(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.Recipients(r.Context())
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleBackupMark(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.MarkBackup(r.Context(), c.sess.account)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	s.action(c, ActionBackupMark, "")
	writeJSON(w, out)
}
