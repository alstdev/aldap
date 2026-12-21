package vault

// This file: the marks of a password in force (SPEC §31.9): found in the
// list of breached passwords at a sign-in, and «must change» (asked by an
// administrator or by the policy of a breached password). A change of
// the password writes a record without them.

import (
	"fmt"
	"time"

	"aldap/internal/events"
)

// Causes of a password that must be changed.
const (
	RequiredAdmin    = "admin"
	RequiredBreached = "breached"
	// RequiredSeparator: the password ends with the separator of the 2FA
	// code (SPEC §35.3).
	RequiredSeparator = "separator"
)

// Kinds of passwords in events.
const (
	EventKindMain    = "main"
	EventKindConsole = "console"
	EventKindApp     = "app"
)

// passwordFlags are the marks of a password in force.
type passwordFlags struct {
	// Breached: a sign-in found the password in the breached list.
	Breached bool `json:"breached,omitempty"`
	// Required is why the password must be changed before anything else
	// (RequiredAdmin, RequiredBreached, RequiredSeparator); "" when it
	// need not.
	Required string `json:"required,omitempty"`
}

// Flags are the marks of a password as the core reads them.
type Flags struct {
	Breached bool
	Required string
}

func (f passwordFlags) public() Flags { return Flags(f) }

// editFlags runs fn on the marks of the password of kind (AgeMain,
// AgeConsole, AgeApp) of the account key and writes the record when fn
// reports a change; ErrNotFound without the password. fn gets when the
// password was set and whether the core generated it.
func (v *Vault) editFlags(key, kind string, fn func(f *passwordFlags, set time.Time, generated bool) bool) error {
	v.pwMu.Lock()
	defer v.pwMu.Unlock()
	switch kind {
	case AgeMain:
		r, err := v.password(key)
		if err != nil {
			return err
		}
		if !fn(&r.passwordFlags, r.Set, false) {
			return nil
		}
		return v.putPassword(key, r)
	case AgeConsole:
		r, err := v.consolePassword(key)
		if err != nil {
			return err
		}
		if !fn(&r.passwordFlags, r.Set, false) {
			return nil
		}
		return v.putConsolePassword(key, r)
	}
	profile, ok := AgeProfile(kind)
	if !ok {
		return fmt.Errorf("vault: kind of password %q: %w", kind, ErrNotFound)
	}
	r, err := v.appRecord(key)
	if err != nil {
		return err
	}
	p, ok := r.Profiles[profile]
	if !ok {
		return ErrNotFound
	}
	if !fn(&p.passwordFlags, p.Set, p.Kind == AppGenerated) {
		return nil
	}
	return v.putAppRecord(key, r)
}

// FlagsOf returns the marks of the password of kind of the account;
// ErrNotFound without the password.
func (v *Vault) FlagsOf(key, kind string) (Flags, error) {
	switch kind {
	case AgeMain:
		r, err := v.password(key)
		if err != nil {
			return Flags{}, err
		}
		return r.public(), nil
	case AgeConsole:
		r, err := v.consolePassword(key)
		if err != nil {
			return Flags{}, err
		}
		return r.public(), nil
	}
	profile, ok := AgeProfile(kind)
	if !ok {
		return Flags{}, fmt.Errorf("vault: kind of password %q: %w", kind, ErrNotFound)
	}
	p, err := v.appPassword(key, profile)
	if err != nil {
		return Flags{}, err
	}
	return p.public(), nil
}

// IsBreached reports the password in the list of breached passwords in
// force; false without a list.
func (v *Vault) IsBreached(password []byte) bool {
	return v.config().Breached.Contains(password)
}

// MarkBreached marks the password of kind of the account as found in the
// breached list, once: a password already marked, a generated password of
// an application and a password set after before, the time of the sign-in
// that found it (changed since), are left as they are. With must the password must
// also be changed (RequiredBreached) unless it already must. It reports
// whether the mark is new and sends password_breached and, with must,
// password_must_change.
func (v *Vault) MarkBreached(a Account, kind string, before time.Time, must bool) (bool, error) {
	marked, required := false, false
	err := v.editFlags(a.Key, kind, func(f *passwordFlags, set time.Time, generated bool) bool {
		if generated || f.Breached || set.After(before) {
			return false
		}
		f.Breached, marked = true, true
		if must && f.Required == "" {
			f.Required, required = RequiredBreached, true
		}
		return true
	})
	if err != nil || !marked {
		return false, err
	}
	ev := passwordEvent(a, kind, events.PasswordBreached)
	ev.Level = events.LevelMedium
	v.ev.Emit(ev)
	if required {
		v.mustChange(a, kind, RequiredBreached, "")
	}
	return true, nil
}

// RequireChange asks for a new password of kind of the account before
// anything else (cause RequiredAdmin), as an expired password: by is the
// administrator. A password that already must be changed is left as it
// is. ErrNotFound without the password.
func (v *Vault) RequireChange(a Account, kind, by string) error {
	return v.require(a, kind, RequiredAdmin, by, time.Time{})
}

// RequireSeparatorChange asks for a new password of kind of the account
// after a sign-in with a password that ends with the separator of the 2FA
// code (cause RequiredSeparator, SPEC §35.3), as RequireChange. A password
// set after before, the time of that sign-in, is left as it is.
func (v *Vault) RequireSeparatorChange(a Account, kind string, before time.Time) error {
	return v.require(a, kind, RequiredSeparator, "", before)
}

// require marks the password of kind as one that must be changed; with
// before, only a password set no later.
func (v *Vault) require(a Account, kind, cause, by string, before time.Time) error {
	required := false
	err := v.editFlags(a.Key, kind, func(f *passwordFlags, set time.Time, _ bool) bool {
		if f.Required != "" || !before.IsZero() && set.After(before) {
			return false
		}
		f.Required, required = cause, true
		return true
	})
	if err != nil {
		return err
	}
	if required {
		v.mustChange(a, kind, cause, by)
	}
	return nil
}

// mustChange sends password_must_change.
func (v *Vault) mustChange(a Account, kind, cause, by string) {
	ev := passwordEvent(a, kind, events.PasswordMustChange)
	ev.Level = events.LevelMedium
	ev.Data["cause"] = cause
	if by != "" {
		ev.Data["by"] = by
	}
	v.ev.Emit(ev)
}

// passwordEvent is an event of the password of kind of the account: never
// the password or its hash.
func passwordEvent(a Account, kind, event string) events.Event {
	ev := events.Event{Event: event, Account: a.Name, Data: map[string]any{"kind": EventKindMain}}
	switch kind {
	case AgeMain:
	case AgeConsole:
		ev.Data["kind"] = EventKindConsole
	default:
		profile, _ := AgeProfile(kind)
		ev.Data["kind"], ev.Profile = EventKindApp, profile
	}
	return ev
}
