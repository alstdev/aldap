package api

// This file: /v1/profiles/{name}/transition, the end of the transition
// period of an application kept in the store (SPEC §18.2), for aldapctl
// app transition; the console sets the same value through the web API.

import (
	"errors"
	"net/http"
	"time"
)

// TransitionRequest sets the end of the transition period.
type TransitionRequest struct {
	Until *time.Time `json:"until"`
}

func (s *Server) handleTransitionSet(w http.ResponseWriter, r *http.Request, _ *call) {
	var req TransitionRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	if req.Until == nil || req.Until.IsZero() {
		writeError(w, http.StatusBadRequest, "bad_request", "until is required")
		return
	}
	s.setTransition(w, r.PathValue("name"), req.Until)
}

// handleTransitionReset returns the end of the transition period to the
// configuration (transition_until).
func (s *Server) handleTransitionReset(w http.ResponseWriter, r *http.Request, _ *call) {
	s.setTransition(w, r.PathValue("name"), nil)
}

func (s *Server) setTransition(w http.ResponseWriter, profile string, until *time.Time) {
	if s.o.Transition == nil {
		vaultError(w, ErrNotVault)
		return
	}
	if err := s.o.Transition(profile, until); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
