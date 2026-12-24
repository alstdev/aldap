package main

// This file: what a sign-in with a password of the list of breached
// passwords does (SPEC §31.9): the password is marked once, with
// password_breached; under breached_on_sign_in = "must_change" it must
// be changed before anything else; the channels get only
// breached_passwords_found, a count without names.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/vault"
)

// foundEvery is the period the matches after the first are counted in.
const foundEvery = time.Hour

// foundTick is how often the end of a period is looked for.
const foundTick = time.Minute

// breachedFound counts the passwords marked as breached for the channels:
// the first match of a period is sent at once, the following ones in one
// event at its end.
type breachedFound struct {
	mu sync.Mutex
	// end is the end of the period in force; pending the matches in it
	// not sent yet.
	end     time.Time
	pending int
}

// add counts a match at now; it returns the count to send at once (0 =
// none).
func (f *breachedFound) add(now time.Time) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now.Before(f.end) {
		f.pending++
		return 0
	}
	f.end, f.pending = now.Add(foundEvery), 0
	return 1
}

// due returns the count to send at now, the end of the period with
// matches (0 = none); a new period starts then.
func (f *breachedFound) due(now time.Time) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pending == 0 || now.Before(f.end) {
		return 0
	}
	n := f.pending
	f.end, f.pending = now.Add(foundEvery), 0
	return n
}

// sendFound sends breached_passwords_found with count n.
func (v *vaultState) sendFound(n int) {
	if n > 0 {
		v.ev.Emit(events.Event{Event: events.BreachedPasswordsFound, Level: events.LevelMedium, Data: map[string]any{"count": n}})
	}
}

// foundLoop sends the count of a period at its end, by the clock now.
func (v *vaultState) foundLoop(now func() time.Time) {
	t := time.NewTicker(foundTick)
	defer t.Stop()
	for {
		select {
		case <-v.ctx.Done():
			return
		case <-t.C:
			v.sendFound(v.found.due(now()))
		}
	}
}

// startFound starts foundLoop with the clock of the vault at its opening:
// the loop never reads vaultClock again, which a test may replace while a
// store opened earlier is still running.
func (v *vaultState) startFound() {
	now := vaultClock
	v.wg.Add(1)
	go func() {
		defer v.wg.Done()
		v.foundLoop(now)
	}()
}

// onSignIn is breached_on_sign_in in force; off before the limits were
// read.
func (v *vaultState) onSignIn() string {
	l, ok := v.limits()
	if !ok || l.OnSignIn == "" {
		return config.BreachedOnSignInOff
	}
	return l.OnSignIn
}

// checkSignIn checks the password of kind of the account a sign-in just
// accepted against the breached list and marks it (MarkBreached): at once
// for the user page and the console, where must_change takes effect for
// the session it opens; in the background for a bind, which holds the
// password only until it returns.
func (v *vaultState) checkSignIn(a vault.Account, kind string, password []byte, wait bool) {
	mode := v.onSignIn()
	if mode == config.BreachedOnSignInOff || v.pw == nil || !v.pw.IsBreached(password) {
		return
	}
	at := vaultClock()
	mark := func() {
		marked, err := v.pw.MarkBreached(a, kind, at, mode == config.BreachedOnSignInMustChange)
		if err != nil {
			v.logger().Warn("breached password not marked", "kind", kind, "err", err)
			return
		}
		if marked {
			v.sendFound(v.found.add(at))
		}
	}
	if wait {
		mark()
		return
	}
	v.wg.Add(1)
	go func() {
		defer v.wg.Done()
		mark()
	}()
}

// signedIn is vdir.LocalOptions.SignedIn.
func (v *vaultState) signedIn(key, name, kind string, password []byte) {
	v.checkSignIn(vault.Account{Key: key, Name: name}, kind, password, false)
}

// endsWithSeparator is vdir.LocalOptions.EndsWithSeparator: the password
// must be changed before its next use (SPEC §35.3).
func (v *vaultState) endsWithSeparator(key, name, kind string) {
	if err := v.pw.RequireSeparatorChange(vault.Account{Key: key, Name: name}, kind, vaultClock()); err != nil {
		v.logger().Warn("password that ends with the separator of the 2FA code not marked", "kind", kind, "err", err)
	}
}

// passwordRequired reports that the password of kind of the account key
// must be changed before anything else (SPEC §31.9); a password that
// cannot be read is not: its check answers for it.
func (v *vaultState) passwordRequired(key, kind string) bool {
	f, err := v.pw.FlagsOf(key, kind)
	return err == nil && f.Required != ""
}

// consoleFlags are the marks of the console password of the account key;
// none without the store of own passwords (the directory checks it).
func (v *vaultState) consoleFlags(key string) (vault.Flags, error) {
	if v.pw == nil {
		return vault.Flags{}, nil
	}
	return v.pw.FlagsOf(key, vault.AgeConsole)
}

// whatPassword names the own password in the log of actions with
// personal data: a change required, its age given out.
const (
	whatPassword    = "password"
	whatPasswordAge = "password_age"
)

// storeKind is the kind of the store (vault.AgeMain, AgeConsole,
// AgeApp(profile)) of the kind of the API (api.AgeKindMain, ...).
func storeKind(kind, profile string) (string, error) {
	switch {
	case kind == api.AgeKindMain && profile == "":
		return vault.AgeMain, nil
	case kind == api.AgeKindConsole && profile == "":
		return vault.AgeConsole, nil
	case kind == api.AgeKindApp && profile != "":
		return vault.AgeApp(profile), nil
	}
	return "", fmt.Errorf("%w: kind is main, console or app with the profile of the application", api.ErrBadRequest)
}

// UserRequireChange implements api.Vault: the token API acts as the role
// admin.
func (c *controller) UserRequireChange(ctx context.Context, account, kind, profile, by string) error {
	return c.UserRequireChangeAs(ctx, account, kind, profile, by, config.RoleAdmin)
}

// UserRequireChangeAs implements webapi.Panel: «Require a change» (SPEC
// §31.9). The role operator does not act on an account with a role in
// the console.
func (c *controller) UserRequireChangeAs(ctx context.Context, account, kind, profile, by, role string) error {
	v, err := c.ownPasswords()
	if err != nil {
		return err
	}
	sk, err := storeKind(kind, profile)
	if err != nil {
		return err
	}
	d := c.daemon()
	ca, err := d.findCopyAccount(account)
	if err != nil {
		return err
	}
	if role != config.RoleAdmin {
		held, err := d.panelRole(&ca.acct)
		if err != nil {
			return err
		}
		if held != "" {
			return fmt.Errorf("%w: account %q has a role in the console; only an administrator with the role admin requires a change of its password", api.ErrForbidden, ca.acct.Name())
		}
	}
	if err := v.pw.RequireChange(vaultAccount(ca.acct), sk, by); err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			return fmt.Errorf("password %s of %q: %w", kind, ca.acct.Name(), api.ErrNotFound)
		}
		return vaultAPIError(err)
	}
	if kind != api.AgeKindApp {
		// The next sign-in asks for the new password. The password of an
		// application opens no session.
		d.endWebSessions(ca.acct.Key())
	}
	d.recordData(ctx, ca.acct.Key(), privacy.LogEntry{Action: privacy.ActRestrict, What: []string{whatPassword}})
	return nil
}
