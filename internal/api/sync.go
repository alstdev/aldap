package api

import (
	"errors"
	"net/http"
	"time"
)

// Errors of the sync guard (SPEC §17.3); they select the HTTP status.
var (
	// ErrNotHeld: the profile has no snapshot held for review.
	ErrNotHeld = errors.New("no snapshot is held for review")
	// ErrHeldChanged: the decision names another snapshot than the one
	// held now (a newer sync replaced it): review it again.
	ErrHeldChanged = errors.New("a newer snapshot is held: review it again")
)

// Decisions on a held snapshot.
const (
	DecisionApprove = "approve"
	DecisionReject  = "reject"
)

// HeldChange is one account a held snapshot removes or disables.
type HeldChange struct {
	Account string `json:"account"`
	DN      string `json:"dn"`
	// Change is removed, disabled, expired or locked_in_ad.
	Change string `json:"change"`
}

// HeldSnapshot is GET /v1/sync/{profile}/held: what the held snapshot
// changes in the current copy of the profile.
type HeldSnapshot struct {
	Profile string `json:"profile"`
	// ID names the snapshot; a decision may carry it so that it applies
	// only to the snapshot that was reviewed.
	ID       string       `json:"id"`
	SyncedAt time.Time    `json:"synced_at"`
	Before   int          `json:"before"`
	After    int          `json:"after"`
	Lost     int          `json:"lost"`
	Percent  float64      `json:"percent"`
	Changes  []HeldChange `json:"changes"`
	// Decision is set in the answer of POST: approve or reject.
	Decision string `json:"decision,omitempty"`
}

// HeldDecision is the body of POST /v1/sync/{profile}/held.
type HeldDecision struct {
	Decision string `json:"decision"`
	ID       string `json:"id,omitempty"`
}

// ReplicaStatus is the copy of one replica profile in /v1/status.
type ReplicaStatus struct {
	Profile string `json:"profile"`
	// Synced is false until the profile has a copy; AgeS and Entries are
	// then 0.
	Synced  bool  `json:"synced"`
	AgeS    int64 `json:"age_s"`
	Entries int   `json:"entries"`
	// Source is upstream, or disk for a copy read from the store at start.
	Source string `json:"source,omitempty"`
	// Held reports a snapshot waiting for review.
	Held bool `json:"held"`
}

// maxHeldID bounds the id of a decision.
const maxHeldID = 64

func heldError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotHeld):
		writeError(w, http.StatusNotFound, "not_held", err.Error())
	case errors.Is(err, ErrHeldChanged):
		writeError(w, http.StatusConflict, "held_changed", err.Error())
	default:
		backendError(w, err)
	}
}

func (s *Server) handleHeld(w http.ResponseWriter, r *http.Request, _ *call) {
	h, err := s.o.Backend.Held(r.PathValue("profile"))
	if err != nil {
		heldError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h)
}

func (s *Server) handleHeldDecide(w http.ResponseWriter, r *http.Request, c *call) {
	var req HeldDecision
	if !decodeJSON(w, r, &req, false) {
		return
	}
	if req.Decision != DecisionApprove && req.Decision != DecisionReject {
		writeError(w, http.StatusBadRequest, "bad_request", "decision must be approve or reject")
		return
	}
	if len(req.ID) > maxHeldID {
		writeError(w, http.StatusBadRequest, "bad_request", "id is too long")
		return
	}
	by, _ := blockSource(c)
	h, err := s.o.Backend.DecideHeld(r.PathValue("profile"), req.Decision == DecisionApprove, req.ID, by)
	if err != nil {
		heldError(w, err)
		return
	}
	h.Decision = req.Decision
	writeJSON(w, http.StatusOK, h)
}
