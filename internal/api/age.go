package api

// This file: the age of passwords (SPEC §31.9): when the age of each
// password ends. Never a password or a hash: the account, the kind of
// the password, its state and the date.

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Kinds and states of the age of passwords.
const (
	AgeKindMain    = "main"
	AgeKindConsole = "console"
	AgeKindApp     = "app"
	// AgeDate: the age ends at Date; AgeNever: no limit; AgeExpired: the
	// age ended at Date.
	AgeDate    = "date"
	AgeNever   = "never"
	AgeExpired = "expired"
)

// MaxExpiryWithin bounds the within parameter.
const MaxExpiryWithin = 87600 * time.Hour

// PasswordAges serves /v1/passwords/expiry (nil = server.mode is neither
// vault nor standalone: 404 not_vault).
type PasswordAges interface {
	PasswordExpiry(q ExpiryQuery) (PasswordExpiryList, error)
}

// ExpiryQuery filters the list. Account names one account: every
// password of it, a limit or not. Within keeps the passwords whose age
// ends within it or ended; without Account and Within it is the warning
// period in force (expire_warning). Kind is AgeKindMain, AgeKindConsole,
// AgeKindApp or "" (every kind).
type ExpiryQuery struct {
	Account string
	Within  *time.Duration
	Kind    string
}

// PasswordExpiryList is GET /v1/passwords/expiry.
type PasswordExpiryList struct {
	// On: a limit of the age is set for at least one kind.
	On bool `json:"on"`
	// Expiring counts the passwords whose age ends within the warning
	// period, Expired those whose age ended: every account, whatever the
	// filter.
	Expiring int `json:"expiring"`
	Expired  int `json:"expired"`
	// Passwords match the filter, the earliest end first.
	Passwords []PasswordExpiry `json:"passwords"`
}

// PasswordExpiry is the age of one password.
type PasswordExpiry struct {
	Account string `json:"account"`
	Kind    string `json:"kind"`
	// Profile is the application of a password of kind app.
	Profile string `json:"profile,omitempty"`
	State   string `json:"state"`
	// Date is when the age ends or ended; absent for AgeNever.
	Date *time.Time `json:"date,omitempty"`
}

// ParseExpiryQuery reads the filter of the list; ErrBadRequest names the
// parameter that is not valid.
func ParseExpiryQuery(r *http.Request) (ExpiryQuery, error) {
	v := r.URL.Query()
	q := ExpiryQuery{Account: strings.TrimSpace(v.Get("account")), Kind: v.Get("kind")}
	if len(q.Account) > 256 {
		return ExpiryQuery{}, fmt.Errorf("%w: account is too long", ErrBadRequest)
	}
	switch q.Kind {
	case "", AgeKindMain, AgeKindConsole, AgeKindApp:
	default:
		return ExpiryQuery{}, fmt.Errorf("%w: kind must be main, console or app", ErrBadRequest)
	}
	if s := v.Get("within"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 || d > MaxExpiryWithin {
			return ExpiryQuery{}, fmt.Errorf("%w: within must be a duration from 0s to 87600h", ErrBadRequest)
		}
		q.Within = &d
	}
	return q, nil
}

func (s *Server) handlePasswordExpiry(w http.ResponseWriter, r *http.Request, _ *call) {
	if s.o.Ages == nil {
		vaultError(w, ErrNotVault)
		return
	}
	q, err := ParseExpiryQuery(r)
	if err != nil {
		vaultError(w, err)
		return
	}
	out, err := s.o.Ages.PasswordExpiry(q)
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
