package api

// This file: /v1/admins, the administrators of the admin console from the
// directory with their console password and 2FA, for aldapctl admins
// (SPEC §29.9, §32.1, §32.2). The console reads the same list through the
// web API.

import (
	"context"
	"net/http"
	"time"
)

// AdminLister serves /v1/admins: the controller of the console implements
// it, so both clients read the same list.
type AdminLister interface {
	Admins() ([]Admin, error)
	// LostAdmins lists the accounts that lost their role, or acted in
	// the console and then left the selection (SPEC §32.3).
	LostAdmins() ([]LostAdmin, error)
}

// AdminLinks creates and revokes the link an administrator from the
// directory signs in to the console with (SPEC §32.1). The API serves it
// on the IPC socket only: a token, admin included, never creates a
// sign-in to the console (SPEC §33.2). The controller of the console
// implements it.
type AdminLinks interface {
	AdminLink(ctx context.Context, account, by string) (UserLink, error)
	// AdminLinkRevoke revokes the valid link; ErrNotFound without one.
	AdminLinkRevoke(ctx context.Context, account, by string) error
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
	// LastConsole is the last sign-in to the console; absent without one.
	LastConsole *time.Time `json:"last_console,omitempty"`
}

// States of a lost account in the directory (LostAdmin.State).
const (
	LostActive   = "active"
	LostDisabled = "disabled"
	LostExpired  = "expired"
	LostGone     = "gone"
)

// LostAdmin is an account that had a role in the console and left the
// selection of administrators with traces of activity (SPEC §32.3).
type LostAdmin struct {
	Account string `json:"account"`
	Key     string `json:"key"`
	// Role is the role it lost; Group the role group it was in.
	Role  string `json:"role"`
	Group string `json:"group,omitempty"`
	// State is what the directory tells now: active (it left the group),
	// disabled, expired or gone; absent until the directory is asked.
	State string `json:"state,omitempty"`
	// Since is when it left the selection, Checked when the directory
	// was last asked.
	Since   time.Time  `json:"since"`
	Checked *time.Time `json:"checked,omitempty"`
	// Deletes is when its data are deleted by the terms of personal data,
	// or when the record of the role leaves.
	Deletes *time.Time `json:"deletes,omitempty"`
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

func (s *Server) handleLostAdmins(w http.ResponseWriter, _ *http.Request, _ *call) {
	if s.o.Admins == nil {
		vaultError(w, ErrNoStore)
		return
	}
	out, err := s.o.Admins.LostAdmins()
	if err != nil {
		vaultError(w, err)
		return
	}
	if out == nil {
		out = []LostAdmin{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) adminLinks(w http.ResponseWriter) (AdminLinks, bool) {
	if s.o.AdminLinks == nil {
		vaultError(w, ErrNoStore)
		return nil, false
	}
	return s.o.AdminLinks, true
}

func (s *Server) handleAdminLink(w http.ResponseWriter, r *http.Request, c *call) {
	a, ok := s.adminLinks(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	l, err := a.AdminLink(r.Context(), account, c.token)
	if err != nil {
		vaultError(w, err)
		return
	}
	// The code is in this answer and nowhere else.
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, l)
}

func (s *Server) handleAdminLinkRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	a, ok := s.adminLinks(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	if err := a.AdminLinkRevoke(r.Context(), account, c.token); err != nil {
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
