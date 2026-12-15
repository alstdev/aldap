package api

// This file: /v1/admins, the administrators of the admin console from the
// directory with their console password and 2FA, for aldapctl admins
// (SPEC §29.9, §32.1, §32.2). The console reads the same list through the
// web API.

import (
	"net/http"
	"time"
)

// AdminLister serves /v1/admins: the controller of the console implements
// it, so both clients read the same list.
type AdminLister interface {
	Admins() ([]Admin, error)
}

// Admin is an administrator of the console from the directory: never a
// secret.
type Admin struct {
	Account string `json:"account"`
	Key     string `json:"key"`
	// Role is viewer, operator or admin.
	Role string `json:"role"`
	// Access is the access state in the directory (User.Access).
	Access  string `json:"access"`
	Blocked bool   `json:"blocked"`
	// TOTP reports a connected authenticator app, TOTPOrigin how it was
	// connected: link (with a link from an administrator; the only one the
	// console accepts) or self (on the user page).
	TOTP       bool   `json:"totp"`
	TOTPOrigin string `json:"totp_origin,omitempty"`
	// ConsolePassword is when the console password was set (server.mode =
	// vault or standalone); absent without one.
	ConsolePassword *time.Time `json:"console_password,omitempty"`
	// ConsolePasswordApplies tells that the console asks for a console
	// password (server.mode = vault or standalone).
	ConsolePasswordApplies bool `json:"console_password_applies"`
	// Link describes the valid link for signing in to the console.
	Link *UserLinkInfo `json:"link,omitempty"`
}

func (s *Server) handleAdmins(w http.ResponseWriter, _ *http.Request, _ *call) {
	if s.o.Admins == nil {
		vaultError(w, ErrNoStore)
		return
	}
	out, err := s.o.Admins.Admins()
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
