package main

// This file: the lock for inactivity for its clients (SPEC §34.3–§34.5):
// the list of the accounts that lose access soon or lost it, and giving
// access back, with its event.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/inactivity"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// whatInactivity names the lock for inactivity in the log of actions
// with personal data (SPEC §27.6).
const whatInactivity = "inactivity"

// inactiveTracker returns the lock for inactivity of vault and standalone
// mode with an unlocked store.
func (d *daemon) inactiveTracker() (*vaultState, error) {
	v := d.state.vault
	if v == nil || v.inactive == nil {
		return nil, api.ErrNotVault
	}
	if v.Locked() {
		return nil, api.ErrStoreLocked
	}
	return v, nil
}

// inactiveStates returns where the accounts of the copies stand within
// horizon (inactivity.ByWarning: the warning period of each rule); only,
// when set, keeps that account alone.
func (v *vaultState) inactiveStates(horizon time.Duration, only string) ([]inactivity.State, error) {
	accounts, ok := v.inactiveAccounts(only)
	if !ok {
		return nil, fmt.Errorf("%w: the copies of the directory are not ready", api.ErrUnavailable)
	}
	states, err := v.inactive.States(accounts, horizon)
	if errors.Is(err, store.ErrLocked) {
		return nil, api.ErrStoreLocked
	}
	return states, err
}

// Inactivity implements api.Inactivity: which accounts lose access soon
// or lost it (SPEC §34.3). Only the accounts of the copies. Each account
// a client of the API receives is an entry of the log of actions with
// personal data (SPEC §27.6).
func (c *controller) Inactivity(ctx context.Context, q api.InactivityQuery) (api.InactivityList, error) {
	out := api.InactivityList{Entries: []api.InactiveEntry{}}
	d := c.daemon()
	v, err := d.inactiveTracker()
	if err != nil {
		return out, err
	}
	out.On = v.inactive.On()
	all, err := v.inactiveStates(inactivity.ByWarning, "")
	if err != nil {
		return out, err
	}
	out.Soon, out.Locked = countInactive(all)
	states := all
	horizon := inactiveHorizon(q)
	key := ""
	if q.Account != "" {
		ca, err := d.findCopyAccount(q.Account)
		if err != nil {
			return out, err
		}
		key = ca.acct.Key()
	}
	if horizon != inactivity.ByWarning {
		if states, err = v.inactiveStates(horizon, key); err != nil {
			return out, err
		}
	}
	refs := d.copyRefs()
	sent := map[string]bool{}
	for _, s := range states {
		e := d.inactiveEntry(s, refs[s.Key])
		if !inactiveMatch(q, key, s, e) {
			continue
		}
		out.Entries = append(out.Entries, e)
		sent[s.Key] = true
	}
	slices.SortStableFunc(out.Entries, compareInactive)
	if privacy.ActorOf(ctx).Role == privacy.RoleAPI {
		if err := d.recordRead(ctx, privacy.LogEntry{Action: privacy.ActExport, What: []string{whatInactivity}}, sortedKeys(sent)...); err != nil {
			return api.InactivityList{}, err
		}
	}
	return out, nil
}

// countInactive counts the accounts that lose access soon and those
// that lost it.
func countInactive(all []inactivity.State) (soon, locked int) {
	for _, s := range all {
		if s.Locked {
			locked++
		} else {
			soon++
		}
	}
	return soon, locked
}

// inactiveHorizon is how far ahead the list q looks: within when given,
// every coming lock of one account, else the warning period.
func inactiveHorizon(q api.InactivityQuery) time.Duration {
	switch {
	case q.Within != nil:
		return *q.Within
	case q.Account != "":
		return api.MaxInactiveWithin
	}
	return inactivity.ByWarning
}

// inactiveMatch reports whether the state s, as the entry e, passes the
// filters of q; key is the account of q.Account, or empty.
func inactiveMatch(q api.InactivityQuery, key string, s inactivity.State, e api.InactiveEntry) bool {
	return (key == "" || s.Key == key) && (q.Kind == "" || e.Kind == q.Kind) &&
		(q.State == "" || e.State == q.State) && (q.Profile == "" || s.Profile == q.Profile)
}

// inactiveEntry is the entry of the list for the state s of the account
// ref.
func (d *daemon) inactiveEntry(s inactivity.State, ref accountRef) api.InactiveEntry {
	name := ref.name
	if name == "" {
		name = s.Name
	}
	e := api.InactiveEntry{Account: name, ID: ref.id, Kind: api.InactiveKindAccount, State: api.InactiveSoon}
	if s.Locked {
		e.State = api.InactiveLocked
	}
	if !s.Date.IsZero() {
		at := s.Date.UTC()
		e.Date = &at
	}
	if s.Profile != "" {
		e.Kind, e.Profile, e.Restore = api.InactiveKindApp, s.Profile, config.InactiveRestoreSelf
		if p := d.cfg.Profiles[s.Profile]; p != nil {
			e.Restore = p.InactiveRestoreBy()
		}
	}
	return e
}

// compareInactive orders the list: the locks first, then by date (the
// earliest first), then by name.
func compareInactive(a, b api.InactiveEntry) int {
	if (a.State == api.InactiveLocked) != (b.State == api.InactiveLocked) {
		if a.State == api.InactiveLocked {
			return -1
		}
		return 1
	}
	var at, bt time.Time
	if a.Date != nil {
		at = *a.Date
	}
	if b.Date != nil {
		bt = *b.Date
	}
	if c := at.Compare(bt); c != 0 {
		return c
	}
	if c := strings.Compare(a.Account, b.Account); c != 0 {
		return c
	}
	return strings.Compare(a.Profile, b.Profile)
}

// InactivityRestore implements api.Inactivity: a client of the API or
// aldapctl acts as the role admin.
func (c *controller) InactivityRestore(ctx context.Context, account, profile, by, source string) error {
	return c.InactivityRestoreAs(ctx, account, profile, by, source, config.RoleAdmin)
}

// InactivityRestoreAs gives an account or its access to an application
// back (SPEC §34.4) for the role role: the role operator does not give
// back an account with a role in the console.
func (c *controller) InactivityRestoreAs(ctx context.Context, account, profile, by, source, role string) error {
	d := c.daemon()
	v, err := d.inactiveTracker()
	if err != nil {
		return err
	}
	ca, err := d.findCopyAccount(account)
	if err != nil {
		return err
	}
	if profile != "" {
		if _, ok := d.cfg.Profiles[profile]; !ok {
			return fmt.Errorf("application %q: %w", profile, api.ErrNotFound)
		}
	} else if role != config.RoleAdmin {
		held, err := d.panelRole(&ca.acct)
		if err != nil {
			return err
		}
		if held != "" {
			return fmt.Errorf("%w: account %q has a role in the console; only an administrator with the role admin gives it back", api.ErrForbidden, ca.acct.Name())
		}
	}
	if v.keys.moving(ca.upstream) {
		return errKeysMoving
	}
	return d.restoreInactive(ctx, v, ca.acct.Key(), ca.acct.Name(), profile, by, source)
}

// restoreInactive lifts the lock of the account key named name (profile
// "") or of its access to profile and reports it.
func (d *daemon) restoreInactive(ctx context.Context, v *vaultState, key, name, profile, by, source string) error {
	_, err := v.inactive.Restore(key, profile)
	switch {
	case errors.Is(err, inactivity.ErrNotLocked):
		what := "account"
		if profile != "" {
			what = "access to " + profile
		}
		return fmt.Errorf("%s of %q is not locked for inactivity: %w", what, name, api.ErrNotFound)
	case errors.Is(err, store.ErrLocked):
		return api.ErrStoreLocked
	case err != nil:
		return err
	}
	ev := events.Event{Event: events.AccountInactiveRestored, Level: events.LevelMedium, Account: name,
		Data: map[string]any{"by": by, "source": source}}
	if profile != "" {
		ev.Event, ev.Profile = events.AppAccessRestored, profile
	}
	v.ev.Emit(ev)
	d.recordData(ctx, key, privacy.LogEntry{Action: privacy.ActChange, What: []string{whatInactivity}})
	return nil
}

// PortalRestoreAccess implements webapi.Portal: the person gives the own
// access to the application profile back with a code of 2FA (SPEC
// §34.4), where inactive_restore = "self". The code is checked only for
// an access that is locked, and used up then. The 2FA must have been
// connected before the access was taken away (restoresSelf): one
// connected since proves the password only.
func (c *controller) PortalRestoreAccess(ctx context.Context, key, profile, code string) error {
	v, u, err := c.portalSelf(key)
	if err != nil {
		return err
	}
	d := c.daemon()
	if v.inactive == nil || profile == "" || v.inactive.Refusal(key, profile) != inactivity.ReasonApp {
		return fmt.Errorf("access to %q is not locked for inactivity: %w", profile, api.ErrNotFound)
	}
	if p := d.cfg.Profiles[profile]; p == nil || p.InactiveRestoreBy() != config.InactiveRestoreSelf {
		return webapi.ErrRestoreByAdmin
	}
	for _, l := range v.inactive.LocksOf(key) {
		if l.Profile != profile {
			continue
		}
		if err := v.restoresSelf(key, l.Date); err != nil {
			return err
		}
	}
	state, err := v.pw.CheckTOTP(key, code)
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return vaultAPIError(err)
	}
	if err := codeRefusal(state); err != nil {
		return err
	}
	return d.restoreInactive(ctx, v, key, u.acct.Name(), profile, u.acct.Name(), api.RestoreSourcePortal)
}

// restoresSelf is nil when the person may give back an access taken away at
// the moment at: with a 2FA connected before it. webapi.ErrNoTOTP without
// 2FA, also for an account with a role in the console and a 2FA not
// connected with a link (SPEC §32.1); webapi.ErrRestoreByAdmin with a 2FA
// connected later.
func (v *vaultState) restoresSelf(key string, at time.Time) error {
	t, enrolled, err := v.pw.TOTPOf(key)
	if err != nil {
		return vaultAPIError(err)
	}
	role, linked, err := v.consoleTOTP(key)
	switch {
	case err != nil:
		return vaultAPIError(err)
	case !enrolled || (role && !linked):
		return webapi.ErrNoTOTP
	case !t.Enrolled.Before(at):
		return webapi.ErrRestoreByAdmin
	}
	return nil
}

// portalInactivity is the lock for inactivity of the account key for the
// person (SPEC §34.3).
func (d *daemon) portalInactivity(v *vaultState, key string) []webapi.PortalInactive {
	states := v.statesOf(key)
	if len(states) == 0 {
		return nil
	}
	out := make([]webapi.PortalInactive, 0, len(states))
	for _, s := range states {
		x := webapi.PortalInactive{Locked: s.Locked, Date: s.Date.UTC()}
		if s.Profile != "" {
			x.Profile, x.Title, x.Restore = s.Profile, s.Profile, config.InactiveRestoreSelf
			if p := d.cfg.Profiles[s.Profile]; p != nil {
				x.Restore = p.InactiveRestoreBy()
				if p.Title != "" {
					x.Title = p.Title
				}
			}
			if s.Locked && v.restoresSelf(key, s.Date) != nil {
				x.Restore = config.InactiveRestoreAdmin
			}
		}
		out = append(out, x)
	}
	return out
}

// statesOf is where the account key stands: the locks set and those that
// come within the warning period; the locks alone while the copies are
// not ready.
func (v *vaultState) statesOf(key string) []inactivity.State {
	if v.inactive == nil {
		return nil
	}
	all, err := v.inactiveStates(inactivity.ByWarning, key)
	if err != nil {
		return v.inactive.LocksOf(key)
	}
	var out []inactivity.State
	for _, s := range all {
		if s.Key == key {
			out = append(out, s)
		}
	}
	return out
}

// accountInactivity is where the account key stands, for its card.
func (d *daemon) accountInactivity(v *vaultState, key string) []api.InactiveEntry {
	states := v.statesOf(key)
	if len(states) == 0 {
		return nil
	}
	ref := d.copyRefs()[key]
	out := make([]api.InactiveEntry, 0, len(states))
	for _, s := range states {
		out = append(out, d.inactiveEntry(s, ref))
	}
	return out
}

// copyInactivity is the lock for inactivity of the account key in the
// copy of its data (SPEC §34.5).
func (d *daemon) copyInactivity(v *vaultState, key string) []privacy.CopyInactive {
	states := v.statesOf(key)
	if len(states) == 0 {
		return nil
	}
	out := make([]privacy.CopyInactive, 0, len(states))
	for _, s := range states {
		x := privacy.CopyInactive{Locked: s.Locked, Date: s.Date}
		if s.Profile != "" {
			x.App = s.Profile
			if p := d.cfg.Profiles[s.Profile]; p != nil && p.Title != "" {
				x.App = p.Title
			}
		}
		out = append(out, x)
	}
	return out
}
