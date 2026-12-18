package webapi

// This file: the lists of breached passwords by link in the console (SPEC
// §31.8): their state and «Download now». A link may carry a token: the
// answers name a list by its position and its host only.

import (
	"fmt"
	"net/http"

	"aldap/internal/api"
)

// ActionBreachedUpdate starts the download of the lists of breached
// passwords by link now (SPEC §31.8, «Download now»).
const ActionBreachedUpdate = "breached_update"

// ownPasswords reports a server.mode with own passwords: only there are
// passwords compared with the lists.
func (s *Server) ownPasswords() bool { return s.o.Mode == "vault" || s.o.Mode == "standalone" }

// errNoLists refuses the calls of the lists outside vault and standalone.
var errNoLists = fmt.Errorf("%w: the lists of breached passwords need server.mode = vault or standalone", api.ErrNotVault)

func (s *Server) handleBreached(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	if !s.ownPasswords() {
		s.panelError(w, errNoLists)
		return
	}
	writeJSON(w, p.BreachedStatus())
}

// handleBreachedUpdate starts the downloads now. It changes no setting,
// but [web.admin] console_read_only forbids every change of the console
// (docs/DECISIONS.md, «Lists of breached passwords by link: details»).
func (s *Server) handleBreachedUpdate(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	if !s.ownPasswords() {
		s.panelError(w, errNoLists)
		return
	}
	if p.Console().ReadOnly {
		s.panelError(w, fmt.Errorf("%w: [web.admin] console_read_only = true", api.ErrNotAllowed))
		return
	}
	if err := p.BreachedUpdate(); err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionBreachedUpdate, "")
	writeJSONStatus(w, http.StatusAccepted, p.BreachedStatus())
}
