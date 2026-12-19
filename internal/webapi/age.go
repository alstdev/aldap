package webapi

// This file: the age of passwords in the console (SPEC §31.9): the
// passwords whose age ends soon or ended.

import (
	"fmt"
	"net/http"

	"aldap/internal/api"
)

// errNoAge refuses the list outside vault and standalone.
var errNoAge = fmt.Errorf("%w: the age of passwords needs server.mode = vault or standalone", api.ErrNotVault)

func (s *Server) handlePasswordExpiry(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	if !s.ownPasswords() {
		s.panelError(w, errNoAge)
		return
	}
	q, err := api.ParseExpiryQuery(r)
	if err != nil {
		s.panelError(w, err)
		return
	}
	out, err := p.PasswordExpiry(q)
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}
