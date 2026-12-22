package webapi

// This file: the trusted systems of a signed-in person (SPEC §36.7): what
// each is told about the person, the code that connects a system and the
// end of a connection. A connected system passes answers of the person on,
// so connecting one takes a 2FA code and the signature of the browser from
// the address of the sign-in; ending a connection takes nothing away but
// that, so the session is enough.

import (
	"errors"
	"net/http"
	"time"

	"aldap/internal/api"
)

// SignSystem is the action of the user page that connects a system; its
// digest is the name of the system.
const SignSystem = "system"

// PortalSystem is a trusted system as the person sees it.
type PortalSystem struct {
	Name string `json:"name"`
	// Decides: the person can answer the requests in the system; without
	// it the system only shows them.
	Decides bool `json:"decides"`
	// Fields are what the system is told about the person besides the
	// requests: login, name, mail.
	Fields []string `json:"fields,omitempty"`
	// Pairs: the person connects the system with a code; Since is when it
	// was connected, absent while it is not. Any other system is set up by
	// the administrator.
	Pairs bool       `json:"pairs,omitempty"`
	Since *time.Time `json:"since,omitempty"`
}

// PortalSystemCodeRequest asks for the code that connects the system; the
// browser signs it (SignSystem).
type PortalSystemCodeRequest struct {
	System string `json:"system"`
	Code   string `json:"code"`
	ActionProof
}

// PortalSystemRequest names a connected system.
type PortalSystemRequest struct {
	System string `json:"system"`
}

// PairingCode is a code that connects a system, in this answer and nowhere
// else.
type PairingCode struct {
	Code    string    `json:"code"`
	Expires time.Time `json:"expires"`
}

// PortalSystems is the part of Portal for the trusted systems.
type PortalSystems interface {
	// PortalSystemCode makes the code that connects the system to the
	// account of key: api.ErrNotFound for a system the person cannot
	// connect, ErrNoTOTP without 2FA, ErrCode for a wrong 2FA code.
	PortalSystemCode(key, system, code string) (PairingCode, error)
	// PortalSystemDisconnect ends the connection of the system;
	// api.ErrNotFound when it is not connected.
	PortalSystemDisconnect(key, system string) error
}

func (s *Server) handlePortalSystemCode(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalSystemCodeRequest
	if !decode(w, r, &req) || !s.checkPageAction(w, c, SignSystem, req.System, req.ActionProof) {
		return
	}
	var out PairingCode
	ok := s.userStep(w, c, false, func(p Portal) error {
		var err error
		out, err = p.PortalSystemCode(c.sess.key, bounded(req.System), bounded(req.Code))
		return err
	})
	if ok {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, out)
	}
}

func (s *Server) handlePortalSystemDisconnect(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalSystemRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.portal(w)
	if !ok {
		return
	}
	switch err := p.PortalSystemDisconnect(c.sess.key, bounded(req.System)); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, api.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "the system is not connected")
	default:
		s.panelError(w, err)
	}
}
