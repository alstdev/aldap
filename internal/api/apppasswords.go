package api

import (
	"net/http"
	"strings"
	"time"
)

// UserAppPassword is a password of an application of an account (SPEC
// §31.5): which application, how it was set and when it was set and last
// used; never the password or its hash.
type UserAppPassword struct {
	Profile string `json:"profile"`
	// Title is the name of the application for people; the profile name
	// without one.
	Title string `json:"title"`
	// Kind is generated or own.
	Kind string    `json:"kind"`
	Set  time.Time `json:"set"`
	// Last is the last sign-in with it; absent before the first.
	Last *time.Time `json:"last,omitempty"`
	// Unused: the profile no longer takes passwords of applications (or
	// is gone); the record stays until it is revoked.
	Unused bool `json:"unused"`
	PasswordMarks
}

// PasswordMarks are the marks of one password (SPEC §31.9).
type PasswordMarks struct {
	// Breached: found in the list of breached passwords at a sign-in.
	Breached bool `json:"breached,omitempty"`
	// Required is admin, breached or separator: the password must be changed before
	// its next use.
	Required string `json:"required,omitempty"`
}

// AppPasswordsRevoked is the answer of DELETE
// /v1/users/{account}/app-passwords.
type AppPasswordsRevoked struct {
	Revoked int `json:"revoked"`
}

// maxProfileLen bounds the {profile} path value.
const maxProfileLen = 128

func (s *Server) handleUserAppPasswords(w http.ResponseWriter, r *http.Request, _ *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	out, err := v.UserAppPasswords(r.Context(), account)
	if err != nil {
		vaultError(w, err)
		return
	}
	if out == nil {
		out = []UserAppPassword{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUserAppPasswordsRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	n, err := v.UserAppPasswordRevoke(r.Context(), account, "", c.token)
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, AppPasswordsRevoked{Revoked: n})
}

func (s *Server) handleUserAppPasswordRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	profile := strings.TrimSpace(r.PathValue("profile"))
	if profile == "" || len(profile) > maxProfileLen {
		writeError(w, http.StatusBadRequest, "bad_request", "profile is required (at most 128 bytes)")
		return
	}
	if _, err := v.UserAppPasswordRevoke(r.Context(), account, profile, c.token); err != nil {
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
