package api

// This file: the planned deletion (SPEC §27.5) under /v1/privacy/planned.

import (
	"errors"
	"net/http"

	"aldap/internal/privacy"
)

// PlannedPostpone puts off the next step of an account: Days from 1 to
// privacy.postpone_max_days, a reason required.
type PlannedPostpone struct {
	Days   int    `json:"days"`
	Reason string `json:"reason"`
}

// HeldConfirm confirms a held pass of deletion with the token of the list
// it was shown with.
type HeldConfirm struct {
	Token string `json:"token"`
}

// HeldResult reports a confirmed pass: the accounts whose secrets were
// deleted, the accounts anonymised and the steps not run.
type HeldResult struct {
	Secrets    int `json:"secrets"`
	Anonymised int `json:"anonymised"`
	Skipped    int `json:"skipped"`
}

func (s *Server) handlePlanned(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, err := p.PlannedDeletion(r.Context())
	if err != nil {
		plannedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePlannedPostpone(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	var in PlannedPostpone
	if !decodeJSON(w, r, &in, false) {
		return
	}
	out, err := p.PostponeDeletion(r.Context(), r.PathValue("id"), in, c.token)
	if err != nil {
		plannedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleHeldConfirm(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	var in HeldConfirm
	if !decodeJSON(w, r, &in, false) {
		return
	}
	out, err := p.ConfirmHeldDeletion(r.Context(), in.Token, c.token)
	if err != nil {
		plannedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func plannedError(w http.ResponseWriter, err error) {
	if errors.Is(err, privacy.ErrCopiesStale) {
		writeError(w, http.StatusServiceUnavailable, "copies_stale", err.Error())
		return
	}
	if errors.Is(err, privacy.ErrHeldChanged) {
		writeError(w, http.StatusConflict, "held_changed", "the held list changed or was run: read it again")
		return
	}
	privacyError(w, err)
}
