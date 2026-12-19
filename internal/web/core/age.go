package core

// This file: the age of passwords (SPEC §31.9): the passwords whose age
// ends soon or ended, the limits in the settings and the step of a
// console session whose password is past its age. Never a password or a
// hash: the account, the kind of the password, its state and the date.

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Kinds of a password with an age.
const (
	AgeKindMain    = "main"
	AgeKindConsole = "console"
	AgeKindApp     = "app"
)

// States of the age of one password in the list.
const (
	// AgeDate: the age ends at the date; AgeNever: no limit; AgeExpired:
	// the age ended at the date.
	AgeDate    = "date"
	AgeNever   = "never"
	AgeExpired = "expired"
)

// States of the age of a password on the user page.
const (
	AgeOK       = "ok"
	AgeExpiring = "expiring"
	AgeOver     = "expired"
)

// ExpiryQuery filters the list of the age of passwords. Account names one
// account: every password of it, a limit or not. Within keeps the
// passwords whose age ends within it or ended; without Account and Within
// the core takes the warning period in force. Kind is one of the AgeKind
// values or "" (every kind).
type ExpiryQuery struct {
	Account string
	Kind    string
	Within  *time.Duration
}

// PasswordExpiryList is the list of the age of passwords.
type PasswordExpiryList struct {
	// On: a limit is set for at least one kind of password.
	On bool `json:"on"`
	// Expiring and Expired count the passwords whose age ends within the
	// warning period or ended: every account, whatever the filter.
	Expiring int `json:"expiring"`
	Expired  int `json:"expired"`
	// Passwords match the filter, the earliest end first.
	Passwords []PasswordExpiry `json:"passwords"`
}

// PasswordExpiry is the age of one password.
type PasswordExpiry struct {
	Account string `json:"account"`
	Kind    string `json:"kind"`
	// Profile is the application of a password of kind AgeKindApp.
	Profile string `json:"profile,omitempty"`
	State   string `json:"state"`
	// Date is when the age ends or ended; nil for AgeNever.
	Date *time.Time `json:"date,omitempty"`
}

// OverviewAge counts the passwords whose age ends soon or ended.
type OverviewAge struct {
	Expiring int `json:"expiring"`
	Expired  int `json:"expired"`
}

// AgeSettings are the limits of the age in seconds (0 = no limit): the
// values of the configuration file, those in force and the bounds. The
// stored values are PolicyOverride.MaxAge, ConsoleMaxAge and
// ExpireWarning. MaxMaxS is 0 for a core that does not describe them.
type AgeSettings struct {
	ConfiguredMaxS        int64 `json:"configured_max_s"`
	ConfiguredConsoleMaxS int64 `json:"configured_console_max_s"`
	ConfiguredWarningS    int64 `json:"configured_warning_s"`
	MaxS                  int64 `json:"max_s"`
	ConsoleMaxS           int64 `json:"console_max_s"`
	WarningS              int64 `json:"warning_s"`
	// A limit is 0 or from MinMaxS to MaxMaxS; the warning from
	// MinWarningS to MaxWarningS.
	MinMaxS     int64 `json:"min_max_s"`
	MaxMaxS     int64 `json:"max_max_s"`
	MinWarningS int64 `json:"min_warning_s"`
	MaxWarningS int64 `json:"max_warning_s"`
}

// Passwords an application with auth = "local" takes (AppValues.Password)
// and how its own passwords are set (AppValues.AppPassword).
const (
	AppTakesMain          = "main"
	AppTakesPerProfile    = "per_profile"
	AppTakesMainOrProfile = "main_or_per_profile"
)

// Warnings of the settings about a limit of the age that is on.
const (
	WarningMaxAge        = "max_age"
	WarningConsoleMaxAge = "console_max_age"
)

// AdminPasswordExpiry lists the passwords whose age ends soon or ended.
// ErrConflict (not_vault) without own passwords; ErrInvalid for a filter
// the core does not take.
func (c *Client) AdminPasswordExpiry(ctx context.Context, who Caller, q ExpiryQuery) (PasswordExpiryList, error) {
	v := url.Values{}
	if q.Account != "" {
		v.Set("account", q.Account)
	}
	if q.Kind != "" {
		v.Set("kind", q.Kind)
	}
	if q.Within != nil {
		v.Set("within", q.Within.String())
	}
	var out PasswordExpiryList
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"passwords/expiry"+query(v), nil, &out)
}
