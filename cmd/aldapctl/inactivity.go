package main

// This file: aldapctl inactivity, which accounts lose access soon or lost
// it for inactivity (/v1/inactivity, SPEC §34.3), aldapctl user
// restore-access, which gives an account or its access to an application
// back, and the keys of the lock for inactivity in aldapctl settings.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"aldap/internal/vault"
)

// Kinds and states of the lock for inactivity, as the API names them.
const (
	inactiveKindAccount = "account"
	inactiveKindApp     = "app"
	inactiveSoon        = "inactive_soon"
	inactiveLocked      = "inactive_locked"
)

// inactivityView mirrors api.InactivityList.
type inactivityView struct {
	On      bool            `json:"on"`
	Soon    int             `json:"soon"`
	Locked  int             `json:"locked"`
	Entries []inactiveEntry `json:"entries"`
}

// inactiveEntry mirrors api.InactiveEntry.
type inactiveEntry struct {
	Account string     `json:"account"`
	ID      string     `json:"id,omitempty"`
	Kind    string     `json:"kind"`
	Profile string     `json:"profile,omitempty"`
	State   string     `json:"state"`
	Date    *time.Time `json:"date,omitempty"`
	Restore string     `json:"restore,omitempty"`
}

// inactivityFilter is the filter of the list: empty values and a nil
// within leave a filter out.
type inactivityFilter struct {
	account, kind, state, profile string
	within                        *time.Duration
}

// Inactivity reads the list.
func (c *client) Inactivity(ctx context.Context, f inactivityFilter) (inactivityView, error) {
	q := url.Values{}
	for k, v := range map[string]string{"account": f.account, "kind": f.kind, "state": f.state, "profile": f.profile} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if f.within != nil {
		q.Set("within", f.within.String())
	}
	path := "/v1/inactivity"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var v inactivityView
	return v, c.getJSON(ctx, path, &v)
}

// writeInactivity writes the list as a table with the counts of every
// account.
func writeInactivity(w io.Writer, v inactivityView, account string) error {
	if !v.On {
		fmt.Fprintln(w, "no lock for inactivity is set (vault.policy.inactive_lock_after, vault.policy.app_inactive_after, profile.<name>.inactive_after)")
	}
	fmt.Fprintf(w, "every account: %d lose access within the warning period, %d lost access\n", v.Soon, v.Locked)
	if len(v.Entries) == 0 {
		if account != "" {
			fmt.Fprintf(w, "%s is not locked for inactivity and no lock is coming\n", account)
		} else {
			fmt.Fprintln(w, "no accounts match")
		}
		return nil
	}
	t := table(w)
	fmt.Fprintln(t, "ACCOUNT\tID\tKIND\tPROFILE\tSTATE\tDATE\tRESTORE")
	for _, e := range v.Entries {
		date := "-"
		if e.Date != nil {
			date = fmtTime(*e.Date)
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", e.Account, dash(e.ID), e.Kind, dash(e.Profile), e.State, date, dash(e.Restore))
	}
	if err := t.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(w, "inactive_soon: DATE is when access ends; inactive_locked: when it ended; RESTORE: who gives access to the application back (self: the person on the user page with a 2FA code)")
	return nil
}

// cmdInactivity lists the accounts and accesses to applications that are
// locked for inactivity or lose access within the warning period (or
// --within); with an account, every coming lock of it.
func cmdInactivity(s *session, args []string) error {
	f := inactivityFilter{kind: s.o.kind, state: s.o.state, profile: s.o.profile}
	switch {
	case f.kind != "" && !slices.Contains([]string{inactiveKindAccount, inactiveKindApp}, f.kind):
		return usagef("--kind: account or app")
	case f.state != "" && !slices.Contains([]string{inactiveSoon, inactiveLocked}, f.state):
		return usagef("--state: inactive_soon or inactive_locked")
	}
	if s.isSet("within") {
		if s.o.within < 0 || s.o.within > maxWithin {
			return usagef("--within: a duration from 0s to 87600h")
		}
		d := s.o.within
		f.within = &d
	}
	if len(args) > 0 {
		f.account = args[0]
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.Inactivity(s.ctx(), f)
	if err != nil {
		return err
	}
	if s.o.json {
		if v.Entries == nil {
			v.Entries = []inactiveEntry{}
		}
		return s.printJSON(v)
	}
	return writeInactivity(s.out(), v, f.account)
}

// UserRestoreAccess gives the account back (profile "") or its access to
// the application profile after a lock for inactivity.
func (c *client) UserRestoreAccess(ctx context.Context, account, profile string) error {
	body := struct {
		Profile string `json:"profile,omitempty"`
	}{profile}
	return c.sendJSON(ctx, http.MethodPost, "/v1/users/"+url.PathEscape(account)+"/restore-access", body, nil)
}

// cmdUserRestoreAccess gives access back after a lock for inactivity
// (SPEC §34.4): the whole account or, with a profile, its access to one
// application. The time of inactivity counts again from now.
func cmdUserRestoreAccess(s *session, args []string) error {
	account, profile := args[0], ""
	if len(args) == 2 {
		profile = args[1]
		if strings.TrimSpace(profile) == "" {
			return usagef("user restore-access: the profile of the application is empty")
		}
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	what := "the account " + account
	if profile != "" {
		what = "the access of " + account + " to the application " + profile
	}
	if err := s.confirm("give back " + what + " locked for inactivity; the time of inactivity counts again from now"); err != nil {
		return err
	}
	if err := c.UserRestoreAccess(s.ctx(), account, profile); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "%s is given back\n", what)
	return nil
}

// Keys of the lock for inactivity in aldapctl settings.
const (
	setInactiveLockAfter = setPolicy + "inactive_lock_after"
	setAppInactiveAfter  = setPolicy + "app_inactive_after"
	setInactiveWarning   = setPolicy + "inactive_warning"
)

// inactiveKeys are the keys of the lock in the order of the console.
var inactiveKeys = []string{setInactiveLockAfter, setAppInactiveAfter, setInactiveWarning}

// inactivitySettingsView mirrors api.InactivitySettings.
type inactivitySettingsView struct {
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

// inactiveOn reports settings that describe the lock for inactivity.
func (v settingsView) inactiveOn() bool { return v.Policy != nil && v.Policy.Inactivity.MaxS > 0 }

// offText writes a value of the lock: 0 is off.
func offText(s int64) string {
	if s <= 0 {
		return "0s (off)"
	}
	return ttlText(s)
}

// inactiveRows are the keys of the lock for inactivity.
func (v settingsView) inactiveRows() []settingRow {
	if !v.inactiveOn() {
		return nil
	}
	a, st := v.Policy.Inactivity, v.Policy.Stored
	limits := "0s = off, " + ttlText(a.MinS) + "-" + ttlText(a.MaxS)
	return []settingRow{
		{key: setInactiveLockAfter, value: offText(a.AccountS), stored: st.InactiveLockAfter != nil, rng: limits},
		{key: setAppInactiveAfter, value: offText(a.AppS), stored: st.AppInactiveAfter != nil, rng: limits},
		{key: setInactiveWarning, value: offText(a.WarningS), stored: st.InactiveWarning != nil,
			rng: "0s = off, " + ttlText(a.MinWarningS) + "-" + ttlText(a.MaxWarningS)},
	}
}

// applyInactive sets a key of the lock as a duration; 0 turns it off, an
// empty value goes back to the configuration. The server checks the
// bounds and the warning against each limit, as for the console.
func (v settingsView) applyInactive(r *settingsRequest, key, value string) error {
	if !v.inactiveOn() {
		return usagef("--set %s: the lock for inactivity is not kept here", key)
	}
	if r.Policy == nil {
		r.Policy = &vault.PolicyOverride{}
	}
	var ptr **int64
	switch key {
	case setInactiveLockAfter:
		ptr = &r.Policy.InactiveLockAfter
	case setAppInactiveAfter:
		ptr = &r.Policy.AppInactiveAfter
	default:
		ptr = &r.Policy.InactiveWarning
	}
	*ptr = nil
	if value == "" {
		return nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d < 0 {
		return usagef("--set %s: a duration such as 2160h is expected (0 = off)", key)
	}
	n := int64(d / time.Second)
	*ptr = &n
	return nil
}
