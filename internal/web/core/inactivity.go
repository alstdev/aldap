package core

// This file: the lock for inactivity (SPEC §34): the accounts that lose
// access soon or lost it, giving access back in the console and on the
// user page, the limits in the settings.

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Kinds and states of the lock for inactivity.
const (
	InactiveKindAccount = "account"
	InactiveKindApp     = "app"
	InactiveSoon        = "inactive_soon"
	InactiveLocked      = "inactive_locked"
	// Who gives access to an application back.
	RestoreSelf  = "self"
	RestoreAdmin = "admin"
)

// InactivityQuery filters the list: Account names one account (every rule
// over it), Within the horizon of the coming locks (the warning period
// when nil), Kind, State and Profile keep one kind, state or application.
type InactivityQuery struct {
	Account string
	Within  *time.Duration
	Kind    string
	State   string
	Profile string
}

// InactivityList is the list of the lock for inactivity: On when a rule
// is in force; Soon and Locked count every account.
type InactivityList struct {
	On      bool            `json:"on"`
	Soon    int             `json:"soon"`
	Locked  int             `json:"locked"`
	Entries []InactiveEntry `json:"entries"`
}

// InactiveEntry is where one account stands under one rule: Profile names
// the application of kind app, Restore who gives its access back; Date
// is when the lock comes or was set.
type InactiveEntry struct {
	Account string     `json:"account"`
	ID      string     `json:"id,omitempty"`
	Kind    string     `json:"kind"`
	Profile string     `json:"profile,omitempty"`
	State   string     `json:"state"`
	Date    *time.Time `json:"date,omitempty"`
	Restore string     `json:"restore,omitempty"`
}

// OverviewInactive counts the lock for inactivity on the overview.
type OverviewInactive struct {
	Soon   int `json:"soon"`
	Locked int `json:"locked"`
}

// InactivitySettings are the limits of the lock for inactivity in seconds
// (0 = off, for the warning too): the values of the configuration file,
// those in force and the bounds. The stored values are
// PolicyOverride.InactiveLockAfter, AppInactiveAfter and InactiveWarning.
// MaxS is 0 for a core that does not describe them.
type InactivitySettings struct {
	ConfiguredAccountS int64 `json:"configured_account_s"`
	ConfiguredAppS     int64 `json:"configured_app_s"`
	ConfiguredWarningS int64 `json:"configured_warning_s"`
	AccountS           int64 `json:"account_s"`
	AppS               int64 `json:"app_s"`
	WarningS           int64 `json:"warning_s"`
	MinS               int64 `json:"min_s"`
	MaxS               int64 `json:"max_s"`
	MinWarningS        int64 `json:"min_warning_s"`
	MaxWarningS        int64 `json:"max_warning_s"`
}

// PortalInactive is a lock for inactivity on the user page: Profile
// (named Title) is empty for the whole account; Locked tells a lock set,
// else it comes at Date; Restore is who gives the access back.
type PortalInactive struct {
	Profile string    `json:"profile,omitempty"`
	Title   string    `json:"title,omitempty"`
	Locked  bool      `json:"locked"`
	Date    time.Time `json:"date"`
	Restore string    `json:"restore,omitempty"`
}

// AdminInactivity lists the lock for inactivity. ErrConflict (not_vault)
// outside vault and standalone; ErrInvalid for a filter the core does not
// take.
func (c *Client) AdminInactivity(ctx context.Context, who Caller, q InactivityQuery) (InactivityList, error) {
	v := url.Values{}
	for k, s := range map[string]string{"account": q.Account, "kind": q.Kind, "state": q.State, "profile": q.Profile} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if q.Within != nil {
		v.Set("within", q.Within.String())
	}
	var out InactivityList
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"inactivity"+query(v), nil, &out)
}

// AdminRestoreAccess gives the account (profile "") or its access to an
// application back after a lock for inactivity.
func (c *Client) AdminRestoreAccess(ctx context.Context, who Caller, account, profile string) error {
	in := struct {
		Profile string `json:"profile,omitempty"`
	}{profile}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"users/"+seg(account)+"/restore-access", in, nil)
}

// PortalRestoreAccess gives the access of the signed-in person to the
// application profile back with a code of 2FA.
func (c *Client) PortalRestoreAccess(ctx context.Context, who Caller, profile, code string) error {
	in := struct {
		Profile string `json:"profile"`
		Code    string `json:"code"`
	}{profile, code}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"restore-access", in, nil)
}
