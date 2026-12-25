package webapi

// This file: the planned deletion (SPEC §27.5) in the console: the steps
// of the next 7 days, a postponement and the confirmation of a held pass
// with a fresh 2FA code.

import (
	"errors"
	"net/http"

	"aldap/internal/api"
	"aldap/internal/privacy"
)

// Actions of admin_action of the planned deletion; the target of a
// postponement is the account key, never the name.
const (
	ActionDeletionPostpone = "deletion_postpone"
	ActionDeletionConfirm  = "deletion_confirm"
)

// PostponeRequest puts off the next step of an account.
type PostponeRequest = api.PlannedPostpone

// HeldConfirmRequest confirms a held pass: the token of the list shown
// and a fresh 2FA code.
type HeldConfirmRequest struct {
	Token string `json:"token"`
	Code  string `json:"code"`
}

func (s *Server) handlePlanned(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.PlannedDeletion(r.Context())
	if err != nil {
		s.plannedError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handlePostpone(w http.ResponseWriter, r *http.Request, c *call) {
	var req PostponeRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.PostponeDeletion(r.Context(), c.params["id"], req, c.sess.account)
	if err != nil {
		s.plannedError(w, err)
		return
	}
	s.action(c, ActionDeletionPostpone, out.ID)
	writeJSON(w, out)
}

func (s *Server) handleHeldConfirm(w http.ResponseWriter, r *http.Request, c *call) {
	var req HeldConfirmRequest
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
	out, err := p.ConfirmHeldDeletion(r.Context(), req.Token, c.sess.account)
	if err != nil {
		s.plannedError(w, err)
		return
	}
	s.action(c, ActionDeletionConfirm, "")
	writeJSON(w, out)
}

func (s *Server) plannedError(w http.ResponseWriter, err error) {
	if errors.Is(err, privacy.ErrCopiesStale) {
		writeError(w, http.StatusServiceUnavailable, "copies_stale", err.Error())
		return
	}
	if errors.Is(err, privacy.ErrHeldChanged) {
		writeError(w, http.StatusConflict, "held_changed", "the held list changed or was run: read it again")
		return
	}
	s.privacyError(w, err)
}
