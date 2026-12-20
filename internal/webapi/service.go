package webapi

// This file: the actions of the console on the service itself (SPEC
// §33.3): reading the configuration file again and a copy of the store
// at once (level 2), and asking for the second key half of the store
// once more (level 3).

import (
	"errors"
	"net/http"

	"aldap/internal/api"
)

// Actions of admin_action on the service (SPEC §33.3, §33.8).
const (
	ActionConfigReload = "config_reload"
	ActionStoreBackup  = "store_backup"
	ActionStoreUnlock  = "store_unlock"
)

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request, c *call) {
	s.change(w, c, ActionConfigReload, "", func(p Panel) error { return p.Reload(r.Context()) })
}

// handleBackupNow writes a copy of the store into store.backup.dir; the
// answer names the copy, which stays on the server.
func (s *Server) handleBackupNow(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.BackupNow(r.Context())
	switch {
	case errors.Is(err, api.ErrUnavailable):
		// The copy failed on the server: a code of its own, so that the
		// console tells it from a core that does not answer.
		writeError(w, http.StatusServiceUnavailable, "backup_failed", "the copy of the store failed: see the event store_backup_failed")
		return
	case err != nil:
		s.panelError(w, err)
		return
	}
	s.action(c, ActionStoreBackup, out.File)
	writeJSON(w, out)
}

// handleStoreUnlock asks for the second key half once more and answers
// the state of the store. A half that did not come is an answer, not a
// failure: the store stays locked and the state says why.
func (s *Server) handleStoreUnlock(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.StoreUnlock(r.Context())
	s.action(c, ActionStoreUnlock, "")
	stays := errors.Is(err, api.ErrUnavailable) && out.State == api.StoreLocked && r.Context().Err() == nil
	if err != nil && !stays {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}
