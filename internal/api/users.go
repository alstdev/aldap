package api

// This file: the accounts of the directory copies and their own passwords
// (SPEC §23.2): GET /v1/users, GET /v1/users/{account},
// POST /v1/users/{account}/link, POST /v1/users/{account}/totp-link,
// DELETE /v1/users/{account}/totp.

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

// ErrNotVault reports a request that needs own passwords: server.mode =
// vault or standalone.
var ErrNotVault = errors.New("the Insigno passwords need server.mode = vault or standalone")

// Access states of an account (User.Access).
const (
	AccessOK       = "ok"
	AccessDisabled = "disabled"
	AccessExpired  = "expired"
	AccessLockedAD = "locked_in_ad"
	// AccessGone: an account with traces of activity that the directory
	// no longer has (SPEC §32.3).
	AccessGone = "gone"
	// AccessLeft: an account with traces of activity that left every copy
	// while the directory keeps it enabled: removed from the groups or
	// filters of the applications, or not looked up yet (SPEC §32.3).
	AccessLeft = "left"
)

// User is one account of the directory copies (docs/openapi.yaml User).
// It carries no hash, no secret and no code.
type User struct {
	Account string `json:"account"`
	Key     string `json:"key"`
	DN      string `json:"dn"`
	UPN     string `json:"upn,omitempty"`
	// Profiles are the profiles whose copy holds the account.
	Profiles []string `json:"profiles"`
	// Access is the access state of SPEC §17.2: ok, disabled, expired or
	// locked_in_ad (the last only with directory.respect_lockout); an
	// account with traces of activity that left every copy also gone or
	// left (SPEC §32.3).
	Access string `json:"access"`
	// Left is when such an account left every copy; absent for an account
	// of the copies. Profiles then are the profiles it was in.
	Left *time.Time `json:"left,omitempty"`
	// Expires is the end of the account in the directory, when it has one.
	Expires *time.Time `json:"expires,omitempty"`
	// Blocked reports an ALDAP block.
	Blocked bool `json:"blocked"`
	// Held: the name belonged to another entry of the directory, and the account
	// waits for the decision of an administrator (SPEC §50.3).
	Held bool `json:"held"`
	// OwnPassword and TOTP report whether an own password is set and 2FA
	// connected.
	OwnPassword bool `json:"own_password"`
	TOTP        bool `json:"totp"`
	// Link describes the valid link for setting a password, if any, and
	// TOTPLink the one for connecting 2FA (SPEC §35.4).
	Link     *UserLinkInfo `json:"link,omitempty"`
	TOTPLink *UserLinkInfo `json:"totp_link,omitempty"`
}

// UserLinkInfo describes a link without its code.
type UserLinkInfo struct {
	Purpose string    `json:"purpose"`
	By      string    `json:"by"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

// UserLink is the answer of POST /v1/users/{account}/link and of
// POST /v1/users/{account}/totp-link. Code is shown once and kept
// nowhere. URL is the address of the page the link opens with the code
// after "#"; it is set for a password link and a link for connecting 2FA
// when web.portal.base_url is configured.
type UserLink struct {
	Account string    `json:"account"`
	Code    string    `json:"code"`
	Purpose string    `json:"purpose"`
	Expires time.Time `json:"expires"`
	URL     string    `json:"url,omitempty"`
}

// maxAccountLen bounds the {account} path value.
const maxAccountLen = 512

// accountParam reads the {account} path value.
func accountParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	a := strings.TrimSpace(r.PathValue("account"))
	if a == "" || len(a) > maxAccountLen {
		writeError(w, http.StatusBadRequest, "bad_request", "account is required (at most 512 bytes)")
		return "", false
	}
	return a, true
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request, _ *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	out, err := v.Users(r.Context())
	if err != nil {
		vaultError(w, err)
		return
	}
	if out == nil {
		out = []User{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request, _ *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	u, err := v.User(r.Context(), account)
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleUserLink(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	writeLink(w, func() (UserLink, error) { return v.UserLink(r.Context(), account, c.token) })
}

// writeLink answers with a new link.
func writeLink(w http.ResponseWriter, create func() (UserLink, error)) {
	l, err := create()
	if err != nil {
		vaultError(w, err)
		return
	}
	// The code is in this answer and nowhere else.
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, l)
}

func (s *Server) handleUserLinkRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	if err := v.UserLinkRevoke(r.Context(), account, c.token); err != nil {
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUserTOTPLink(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	writeLink(w, func() (UserLink, error) { return v.UserTOTPLink(r.Context(), account, c.token) })
}

func (s *Server) handleUserTOTPLinkRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	if err := v.UserTOTPLinkRevoke(r.Context(), account, c.token); err != nil {
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUserPasswordRemove(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	if err := v.UserPasswordRemove(r.Context(), account, c.token); err != nil {
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUserTOTPReset(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	if err := v.UserTOTPReset(r.Context(), account, c.token); err != nil {
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
