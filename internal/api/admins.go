package api

// This file: /v1/admins, the administrators of the admin console from the
// directory with their console password and 2FA, for aldapctl admins
// (SPEC §29.9, §32.1, §32.2). The console reads the same list through the
// web API.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"
)

// AdminLister serves /v1/admins: the controller of the console implements
// it, so both clients read the same list.
type AdminLister interface {
	Admins() ([]Admin, error)
	// LostAdmins lists the accounts that lost their role, or acted in
	// the console and then left the selection (SPEC §32.3).
	LostAdmins() ([]LostAdmin, error)
	// ConfirmLost confirms the loss of a role of the accounts with the keys,
	// which a reading of the groups that was not complete left open (SPEC
	// §50.2, rule 8), and returns their names; ErrLossKnown when none waits.
	ConfirmLost(ctx context.Context, keys []string, by string) ([]string, error)
}

// ErrLossKnown says that none of the accounts waits for a confirmation.
var ErrLossKnown = errors.New("no such account waits for a confirmation that it lost its role")

// LossConfirm is the body of POST /v1/admins/lost.
type LossConfirm struct {
	Keys []string `json:"keys"`
}

// LossConfirmed is the answer of POST /v1/admins/lost.
type LossConfirmed struct {
	// Confirmed are the names of the accounts that waited.
	Confirmed []string `json:"confirmed"`
}

// Check reports what is wrong with a confirmation; "" for a valid one.
func (l *LossConfirm) Check() string {
	switch {
	case len(l.Keys) == 0:
		return "keys is empty"
	case len(l.Keys) > maxNames:
		return "too many keys"
	case slices.ContainsFunc(l.Keys, func(k string) bool { return k == "" || len(k) > 128 }):
		return "a key is not valid"
	}
	return ""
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
	// Held: waits for a decision about its name, as in User.
	Held bool `json:"held"`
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
	// Waiting: the groups of the administrators were not read in full, so the
	// loss of the role is not confirmed (SPEC §50.2, rule 8). The role is taken;
	// the admin panel password and the link stay.
	Waiting bool `json:"waiting"`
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

func (s *Server) handleConfirmLost(w http.ResponseWriter, r *http.Request, c *call) {
	if s.o.Admins == nil {
		vaultError(w, ErrNoStore)
		return
	}
	var req LossConfirm
	if !decodeJSON(w, r, &req, false) {
		return
	}
	if text := req.Check(); text != "" {
		writeError(w, http.StatusBadRequest, "bad_request", text)
		return
	}
	by, _ := blockSource(c)
	out, err := s.o.Admins.ConfirmLost(r.Context(), req.Keys, by)
	if errors.Is(err, ErrLossKnown) {
		writeError(w, http.StatusNotFound, "not_waiting", err.Error())
		return
	}
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, LossConfirmed{Confirmed: out})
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
