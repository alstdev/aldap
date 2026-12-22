package webapi

import (
	"context"
	"net/http"
	"time"

	"aldap/internal/api"
)

// PortalAppPassword is an application of the person that takes a password
// of its own (SPEC §31.4): never the password or its hash.
type PortalAppPassword struct {
	Profile string `json:"profile"`
	// Title is the name of the application for people.
	Title string `json:"title"`
	// Mode is how the password is set: generated (made by ALDAP, shown
	// once) or own (chosen by the person).
	Mode string `json:"mode"`
	// Only: the application takes only this password from this person
	// now, neither the own one nor that of the directory.
	Only bool `json:"only"`
	// Main is the other password the application takes: MainOwn (the own
	// one), MainDirectory (now the password of the directory, in the
	// transition period until MainUntil) or MainMissing (an own one, which
	// the person does not have yet); absent when it takes no other (SPEC
	// §40.4).
	Main      string     `json:"main,omitempty"`
	MainUntil *time.Time `json:"main_until,omitempty"`
	// RevokedUntil is, with a password of the application set, until when
	// the application takes the password of the directory once that
	// password is revoked; absent when it would not.
	RevokedUntil *time.Time `json:"revoked_until,omitempty"`
	// Set is when the password was set; absent without one.
	Set *time.Time `json:"set,omitempty"`
	// Last is the last sign-in with it; absent before the first.
	Last *time.Time `json:"last,omitempty"`
	// PasswordExpires is when the age of the password ends and Age its
	// state (ok, expiring, expired); both absent without a limit (SPEC
	// §31.9).
	PasswordExpires *time.Time `json:"password_expires,omitempty"`
	Age             string     `json:"age,omitempty"`
	// The marks of the password (SPEC §31.9): found in the list of
	// breached passwords, must be changed.
	api.PasswordMarks
}

// Values of PortalAppPassword.Main.
const (
	MainOwn       = "own"
	MainDirectory = "directory"
	MainMissing   = "missing"
)

// PortalAppPasswords is the part of Portal for the passwords of
// applications. Every call is confirmed with the password the person signs
// in to the page with and, with 2FA, a code: ErrPassword and ErrCode as in
// PortalChangePassword; api.ErrNotFound for a profile that is not one of
// the person's applications with a password of its own; the code is used
// up only for a change that is made.
type PortalAppPasswords interface {
	// PortalAppPasswordGenerate makes a new password for the application
	// (app_password = "generated") and returns it: it is shown once.
	PortalAppPasswordGenerate(ctx context.Context, key, profile, current, code string) (string, error)
	// PortalAppPasswordSet keeps the password the person chose
	// (app_password = "own"); a *vault.PolicyError for one the policy
	// refuses.
	PortalAppPasswordSet(ctx context.Context, key, profile, current, code, password string) error
	// PortalAppPasswordRevoke revokes the password of the application.
	PortalAppPasswordRevoke(ctx context.Context, key, profile, current, code string) error
}

// PortalAppPasswordRequest revokes the password of the application of
// Profile.
type PortalAppPasswordRequest struct {
	Profile string `json:"profile"`
	Current string `json:"current"`
	Code    string `json:"code"`
}

// PortalAppPasswordNewRequest makes a password for the application of
// Profile. A new password of an application acts as a second factor, so
// the browser signs the request (SignAppPassword, SPEC §36.6).
type PortalAppPasswordNewRequest struct {
	Profile string `json:"profile"`
	Current string `json:"current"`
	Code    string `json:"code"`
	ActionProof
}

// PortalAppPasswordSetRequest keeps the password the person chose for the
// application of Profile; signed like PortalAppPasswordNewRequest.
type PortalAppPasswordSetRequest struct {
	Profile  string `json:"profile"`
	Current  string `json:"current"`
	Code     string `json:"code"`
	Password string `json:"password"`
	ActionProof
}

// GeneratedPassword is the answer of POST app-passwords/generate: the
// password is in this answer and nowhere else.
type GeneratedPassword struct {
	Password string `json:"password"`
}

func (s *Server) handlePortalAppGenerate(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalAppPasswordNewRequest
	if !decode(w, r, &req) || !s.checkPageAction(w, c, SignAppPassword, req.Profile, req.ActionProof) {
		return
	}
	var pw string
	ok := s.userStep(w, c, true, func(p Portal) error {
		var err error
		pw, err = p.PortalAppPasswordGenerate(r.Context(), c.sess.key, bounded(req.Profile), bounded(req.Current), req.Code)
		return err
	})
	if ok {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, GeneratedPassword{Password: pw})
	}
}

func (s *Server) handlePortalAppSet(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalAppPasswordSetRequest
	if !decode(w, r, &req) || !s.checkPageAction(w, c, SignAppPassword, req.Profile, req.ActionProof) {
		return
	}
	ok := s.userStep(w, c, true, func(p Portal) error {
		return p.PortalAppPasswordSet(r.Context(), c.sess.key, bounded(req.Profile), bounded(req.Current), req.Code, req.Password)
	})
	if ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

// PortalRestoreRequest gives the access to the application of Profile
// back with a code of 2FA (SPEC §34.4).
type PortalRestoreRequest struct {
	Profile string `json:"profile"`
	Code    string `json:"code"`
}

func (s *Server) handlePortalRestore(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalRestoreRequest
	if !decode(w, r, &req) {
		return
	}
	if len(req.Profile) > maxParamLen {
		writeError(w, http.StatusBadRequest, "bad_request", "profile is too long")
		return
	}
	ok := s.userStep(w, c, false, func(p Portal) error {
		return p.PortalRestoreAccess(r.Context(), c.sess.key, req.Profile, bounded(req.Code))
	})
	if ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handlePortalAppRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalAppPasswordRequest
	if !decode(w, r, &req) {
		return
	}
	ok := s.userStep(w, c, true, func(p Portal) error {
		return p.PortalAppPasswordRevoke(r.Context(), c.sess.key, bounded(req.Profile), bounded(req.Current), req.Code)
	})
	if ok {
		w.WriteHeader(http.StatusNoContent)
	}
}
