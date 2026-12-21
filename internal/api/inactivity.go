package api

// This file: the lock for inactivity (SPEC §34): which accounts lose
// access soon or lost it, for an external notification system, the
// console and the CLI, and giving access back.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Kinds and states of the lock for inactivity (SPEC §34.3).
const (
	InactiveKindAccount = "account"
	InactiveKindApp     = "app"
	// InactiveSoon: the lock comes at Date; InactiveLocked: the account
	// or its access to the application was locked at Date.
	InactiveSoon   = "inactive_soon"
	InactiveLocked = "inactive_locked"
)

// Sources of a return of access besides those of the blocks (api, cli):
// the console and the user page.
const (
	RestoreSourcePanel  = "panel"
	RestoreSourcePortal = "portal"
)

// ScopeInactivityRead reads the lock for inactivity for an external
// notification system (SPEC §34.3).
const ScopeInactivityRead = "inactivity:read"

// MaxInactiveWithin bounds the within parameter.
const MaxInactiveWithin = 87600 * time.Hour

// Inactivity serves /v1/inactivity and the return of access (nil =
// server.mode is neither vault nor standalone: 404 not_vault).
type Inactivity interface {
	Inactivity(ctx context.Context, q InactivityQuery) (InactivityList, error)
	// InactivityRestore gives the account back (profile "") or its access
	// to the application profile; by names who did it, source where
	// (panel, api, cli or portal, as the blocks name it). ErrNotFound: not locked for
	// inactivity; ErrForbidden: an operator for an account with a role in
	// the console.
	InactivityRestore(ctx context.Context, account, profile, by, source string) error
}

// InactivityQuery filters the list. Account names one account: every
// rule in force over it. Within keeps the locks that come within it and
// those set; without Account and Within the warning period of each rule
// (none with the warning "off"). Kind is InactiveKindAccount,
// InactiveKindApp or ""; State InactiveSoon, InactiveLocked or "";
// Profile keeps one application.
type InactivityQuery struct {
	Account string
	Within  *time.Duration
	Kind    string
	State   string
	Profile string
}

// InactivityList is GET /v1/inactivity.
type InactivityList struct {
	// On: a rule is in force.
	On bool `json:"on"`
	// Soon and Locked count the accounts and the accesses of every
	// account, whatever the filter.
	Soon   int `json:"soon"`
	Locked int `json:"locked"`
	// Entries match the filter: the locks first, then the earliest coming
	// lock.
	Entries []InactiveEntry `json:"entries"`
}

// InactiveEntry is where one account stands under one rule.
type InactiveEntry struct {
	Account string `json:"account"`
	// ID is the identifier of the account in the directory: objectGUID
	// (ad), entryUUID (standalone) or the value of id_attribute; absent
	// when the account has none.
	ID   string `json:"id,omitempty"`
	Kind string `json:"kind"`
	// Profile is the application of kind app.
	Profile string `json:"profile,omitempty"`
	State   string `json:"state"`
	// Date is when the lock comes or was set; absent for a lock read
	// while the store was locked.
	Date *time.Time `json:"date,omitempty"`
	// Restore is who gives access to the application back: self or admin
	// (kind app).
	Restore string `json:"restore,omitempty"`
}

// RestoreAccess is the body of POST /v1/users/{account}/restore-access:
// Profile names the application, empty for the whole account.
type RestoreAccess struct {
	Profile string `json:"profile,omitempty"`
}

// InactivitySettings is the lock for inactivity in seconds (0 = off):
// the values of the configuration file, those in force and the bounds.
// The stored values are PolicySettings.Stored (inactive_lock_after_s,
// app_inactive_after_s, inactive_warning_s).
type InactivitySettings struct {
	ConfiguredAccountS int64 `json:"configured_account_s"`
	ConfiguredAppS     int64 `json:"configured_app_s"`
	ConfiguredWarningS int64 `json:"configured_warning_s"`
	AccountS           int64 `json:"account_s"`
	AppS               int64 `json:"app_s"`
	WarningS           int64 `json:"warning_s"`
	// A limit is 0 or MinS-MaxS; the warning 0 or MinWarningS-MaxWarningS.
	MinS        int64 `json:"min_s"`
	MaxS        int64 `json:"max_s"`
	MinWarningS int64 `json:"min_warning_s"`
	MaxWarningS int64 `json:"max_warning_s"`
}

// ParseInactivityQuery reads the filter of the list; ErrBadRequest names
// the parameter that is not valid.
func ParseInactivityQuery(r *http.Request) (InactivityQuery, error) {
	v := r.URL.Query()
	q := InactivityQuery{Account: strings.TrimSpace(v.Get("account")), Kind: v.Get("kind"), State: v.Get("state"), Profile: v.Get("profile")}
	if len(q.Account) > 256 || len(q.Profile) > 256 {
		return InactivityQuery{}, fmt.Errorf("%w: account or profile is too long", ErrBadRequest)
	}
	switch q.Kind {
	case "", InactiveKindAccount, InactiveKindApp:
	default:
		return InactivityQuery{}, fmt.Errorf("%w: kind must be account or app", ErrBadRequest)
	}
	switch q.State {
	case "", InactiveSoon, InactiveLocked:
	default:
		return InactivityQuery{}, fmt.Errorf("%w: state must be inactive_soon or inactive_locked", ErrBadRequest)
	}
	if s := v.Get("within"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 || d > MaxInactiveWithin {
			return InactivityQuery{}, fmt.Errorf("%w: within must be a duration from 0s to 87600h", ErrBadRequest)
		}
		q.Within = &d
	}
	return q, nil
}

func (s *Server) handleInactivity(w http.ResponseWriter, r *http.Request, _ *call) {
	if s.o.Inactivity == nil {
		vaultError(w, ErrNotVault)
		return
	}
	q, err := ParseInactivityQuery(r)
	if err != nil {
		vaultError(w, err)
		return
	}
	out, err := s.o.Inactivity.Inactivity(r.Context(), q)
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleRestoreAccess gives an account or its access to an application
// back after a lock for inactivity (SPEC §34.4): 204, 404 when it is not
// locked.
func (s *Server) handleRestoreAccess(w http.ResponseWriter, r *http.Request, c *call) {
	if s.o.Inactivity == nil {
		vaultError(w, ErrNotVault)
		return
	}
	account, ok := accountParam(w, r)
	if !ok {
		return
	}
	var body RestoreAccess
	if !decodeJSON(w, r, &body, true) {
		return
	}
	if len(body.Profile) > 256 {
		vaultError(w, fmt.Errorf("%w: profile is too long", ErrBadRequest))
		return
	}
	by, source := blockSource(c)
	if err := s.o.Inactivity.InactivityRestore(r.Context(), account, body.Profile, by, source); err != nil {
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
