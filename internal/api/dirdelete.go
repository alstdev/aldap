package api

// This file: marking users and groups of the own directory for deletion,
// restoring them, and the mass actions over users (SPEC §25.9, §29.2).

import (
	"errors"
	"net/http"

	"aldap/internal/directory"
)

// bulkConfirm is the answer to a mass action over more accounts than
// privacy.mass_guard: the accounts it would change and the confirmation to
// send back with the same list.
type bulkConfirm struct {
	Error   string          `json:"error"`
	Code    string          `json:"code"`
	Count   int             `json:"count"`
	Items   []directory.Ref `json:"items"`
	Confirm string          `json:"confirm"`
}

func (s *Server) handleDirUserDelete(w http.ResponseWriter, r *http.Request, c *call) {
	s.dirDelete(w, r, c, true, func(d Directory, id string, v *int64) (any, error) { return d.DeleteUser(id, v, c.token) })
}

func (s *Server) handleDirGroupDelete(w http.ResponseWriter, r *http.Request, c *call) {
	s.dirDelete(w, r, c, true, func(d Directory, id string, v *int64) (any, error) { return d.DeleteGroup(id, v, c.token) })
}

func (s *Server) handleDirUserRestore(w http.ResponseWriter, r *http.Request, c *call) {
	s.dirDelete(w, r, c, false, func(d Directory, id string, _ *int64) (any, error) { return d.RestoreUser(id, c.token) })
}

func (s *Server) handleDirGroupRestore(w http.ResponseWriter, r *http.Request, c *call) {
	s.dirDelete(w, r, c, false, func(d Directory, id string, _ *int64) (any, error) { return d.RestoreGroup(id, c.token) })
}

// dirDelete runs a mark (with ?version=) or a restore of the entry {id}
// and answers the entry.
func (s *Server) dirDelete(w http.ResponseWriter, r *http.Request, c *call, withVersion bool, run func(Directory, string, *int64) (any, error)) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var v *int64
	if withVersion {
		if v, ok = versionParam(w, r); !ok {
			return
		}
	}
	out, err := run(d, id, v)
	if err != nil {
		dirError(w, err)
		return
	}
	s.answerChange(w, r, c, http.StatusOK, out)
}

func (s *Server) handleDirBulk(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	var in directory.BulkInput
	if !decodeJSON(w, r, &in, false) {
		return
	}
	res, err := d.Bulk(in, c.token)
	var ce *directory.BulkConfirmError
	if errors.As(err, &ce) {
		writeJSON(w, http.StatusConflict, bulkConfirm{Error: err.Error(), Code: "confirm", Count: ce.Count, Items: ce.Items, Confirm: ce.Token})
		return
	}
	if err != nil {
		dirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
