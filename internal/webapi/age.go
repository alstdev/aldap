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

func (s *Server) handlePasswordExpiry(w http.ResponseWriter, r *http.Request, c *call) {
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
	q.Console, q.NoConsole = true, c.lowerRole()
	switch r.URL.Query().Get("breached") {
	case "":
	case "1":
		if !c.seesWeakness() {
			s.refuseView(w, c, "passwords/expiry", "breached")
			return
		}
		q.Breached = true
	default:
		s.panelError(w, fmt.Errorf("%w: breached must be 1", api.ErrBadRequest))
		return
	}
	out, err := p.PasswordExpiry(r.Context(), q)
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}
