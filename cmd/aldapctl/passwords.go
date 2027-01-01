package main

// This file: aldapctl passwords expiry, when the age of each password
// ends and which passwords must be changed (/v1/passwords/expiry, SPEC
// §31.9), aldapctl user require-change, and the keys of the age in
// aldapctl settings. Never a password or a hash: the account, the kind of
// the password, its state and the date.

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"aldap/internal/vault"
)

// Kinds of the passwords with an age, as the API names them.
const (
	ageKindMain    = "main"
	ageKindConsole = "console"
	ageKindApp     = "app"
)

// maxWithin bounds --within, as the API does.
const maxWithin = 87600 * time.Hour

// expiryView mirrors api.PasswordExpiryList.
type expiryView struct {
	On         bool          `json:"on"`
	Expiring   int           `json:"expiring"`
	Expired    int           `json:"expired"`
	MustChange int           `json:"must_change"`
	Passwords  []expiryEntry `json:"passwords"`
}

// expiryEntry mirrors api.PasswordExpiry.
type expiryEntry struct {
	Account string     `json:"account"`
	ID      string     `json:"id,omitempty"`
	Kind    string     `json:"kind"`
	Profile string     `json:"profile,omitempty"`
	State   string     `json:"state"`
	Date    *time.Time `json:"date,omitempty"`
}

// ageStateMustChange is the state of a password that must be changed
// before its next use.
const ageStateMustChange = "must_change"

// PasswordExpiry reads the list; an empty account, kind or a nil within
// leaves the filter out.
func (c *client) PasswordExpiry(ctx context.Context, account, kind string, within *time.Duration) (expiryView, error) {
	q := url.Values{}
	if account != "" {
		q.Set("account", account)
	}
	if kind != "" {
		q.Set("kind", kind)
	}
	if within != nil {
		q.Set("within", within.String())
	}
	path := "/v1/passwords/expiry"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var v expiryView
	return v, c.getJSON(ctx, path, &v)
}

// writeExpiry writes the list as a table with the counts of every
// account.
func writeExpiry(w io.Writer, v expiryView, account string) error {
	if !v.On {
		putln(w, "no limit of the age of passwords is set (vault.policy.max_age, vault.policy.console_max_age, profile.<name>.app_password_max_age)")
	}
	putf(w, "every account: %d expire within the warning period, %d expired, %d must be changed\n", v.Expiring, v.Expired, v.MustChange)
	if len(v.Passwords) == 0 {
		if account != "" {
			putf(w, "%s has no passwords with an age\n", account)
		} else {
			putln(w, "no passwords match")
		}
		return nil
	}
	t := table(w)
	putln(t, "ACCOUNT\tID\tKIND\tPROFILE\tSTATE\tDATE")
	must := false
	for _, e := range v.Passwords {
		date := "-"
		if e.Date != nil {
			date = fmtTime(*e.Date)
		}
		must = must || e.State == ageStateMustChange
		putf(t, "%s\t%s\t%s\t%s\t%s\t%s\n", e.Account, dash(e.ID), e.Kind, dash(e.Profile), e.State, date)
	}
	if err := t.Flush(); err != nil {
		return err
	}
	if must {
		putln(w, "must_change: the password must be changed before its next use; DATE is the end of its age, if a limit is set")
	}
	return nil
}

// cmdPasswordsExpiry lists the passwords whose age ends within the
// warning period (or --within) or ended and those that must be changed;
// with an account, every password of it.
func cmdPasswordsExpiry(s *session, args []string) error {
	kind := s.o.kind
	if kind != "" && !slices.Contains([]string{ageKindMain, ageKindConsole, ageKindApp}, kind) {
		return usagef("--kind: main, console or app")
	}
	var within *time.Duration
	if s.isSet("within") {
		if s.o.within < 0 || s.o.within > maxWithin {
			return usagef("--within: a duration from 0s to 87600h")
		}
		d := s.o.within
		within = &d
	}
	account := ""
	if len(args) > 0 {
		account = args[0]
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.PasswordExpiry(s.ctx(), account, kind, within)
	if err != nil {
		return err
	}
	if s.o.json {
		if v.Passwords == nil {
			v.Passwords = []expiryEntry{}
		}
		return s.printJSON(v)
	}
	return writeExpiry(s.out(), v, account)
}

// requireKinds are the kinds of password a change is required of.
var requireKinds = []string{ageKindMain, ageKindConsole, ageKindApp}

// UserRequireChange asks for a new password of the account before its
// next use: kind main, console or app with the profile of the
// application.
func (c *client) UserRequireChange(ctx context.Context, account, kind, profile string) error {
	body := struct {
		Kind    string `json:"kind"`
		Profile string `json:"profile,omitempty"`
	}{kind, profile}
	return c.sendJSON(ctx, http.MethodPost, "/v1/users/"+url.PathEscape(account)+"/require-change", body, nil)
}

// cmdUserRequireChange asks for a new password of an account before its
// next use (SPEC §31.9): the main password, the console password or the
// password of one application, which then needs the profile.
func cmdUserRequireChange(s *session, args []string) error {
	account, kind, profile := args[0], args[1], ""
	if len(args) == 3 {
		profile = args[2]
	}
	switch {
	case !slices.Contains(requireKinds, kind):
		return usagef("user require-change: the kind of password is main, console or app")
	case kind == ageKindApp && strings.TrimSpace(profile) == "":
		return usagef("user require-change: app needs the profile of the application")
	case kind != ageKindApp && len(args) == 3:
		return usagef("user require-change: a profile goes with app only")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	what := "the " + kind + " password of " + account
	switch kind {
	case ageKindConsole:
		what = "the admin panel password of " + account
	case ageKindApp:
		what = "the password of the application " + profile + " of " + account
	}
	if err := s.confirm("require a change of " + what + "; it stops working for anything but the change"); err != nil {
		return err
	}
	if err := c.UserRequireChange(s.ctx(), account, kind, profile); err != nil {
		return err
	}
	putf(s.out(), "a change of %s is required\n", what)
	return nil
}

// Keys of the age of passwords in aldapctl settings.
const (
	setMaxAge        = setPolicy + "max_age"
	setConsoleMaxAge = setPolicy + "console_max_age"
	setExpireWarning = setPolicy + "expire_warning"
)

// ageKeys are the keys of the age in the order of the console.
var ageKeys = []string{setMaxAge, setConsoleMaxAge, setExpireWarning}

// ageSettingsView mirrors api.AgeSettings.
type ageSettingsView struct {
	ConfiguredMaxS        int64 `json:"configured_max_s"`
	ConfiguredConsoleMaxS int64 `json:"configured_console_max_s"`
	ConfiguredWarningS    int64 `json:"configured_warning_s"`
	MaxS                  int64 `json:"max_s"`
	ConsoleMaxS           int64 `json:"console_max_s"`
	WarningS              int64 `json:"warning_s"`
	MinMaxS               int64 `json:"min_max_s"`
	MaxMaxS               int64 `json:"max_max_s"`
	MinWarningS           int64 `json:"min_warning_s"`
	MaxWarningS           int64 `json:"max_warning_s"`
}

// ageOn reports settings that describe the age of passwords.
func (v settingsView) ageOn() bool { return v.Policy != nil && v.Policy.Age.MaxMaxS > 0 }

// limitText writes a limit of the age: 0 is none.
func limitText(s int64) string {
	if s <= 0 {
		return "0s (none)"
	}
	return ttlText(s)
}

// ageRows are the keys of the age of passwords.
func (v settingsView) ageRows() []settingRow {
	if !v.ageOn() {
		return nil
	}
	a, st := v.Policy.Age, v.Policy.Stored
	limits := "0s = none, " + ttlText(a.MinMaxS) + "-" + ttlText(a.MaxMaxS)
	return []settingRow{
		{key: setMaxAge, value: limitText(a.MaxS), stored: st.MaxAge != nil, rng: limits},
		{key: setConsoleMaxAge, value: limitText(a.ConsoleMaxS), stored: st.ConsoleMaxAge != nil, rng: limits},
		{key: setExpireWarning, value: ttlText(a.WarningS), stored: st.ExpireWarning != nil, rng: ttlText(a.MinWarningS) + "-" + ttlText(a.MaxWarningS)},
	}
}

// applyAge sets a key of the age as a duration; 0 turns a limit off, an
// empty value goes back to the configuration. The server checks the
// bounds, as for the console.
func (v settingsView) applyAge(r *settingsRequest, key, value string) error {
	if !v.ageOn() {
		return usagef("--set %s: the age of passwords is not kept here", key)
	}
	if r.Policy == nil {
		r.Policy = &vault.PolicyOverride{}
	}
	var ptr **int64
	switch key {
	case setMaxAge:
		ptr = &r.Policy.MaxAge
	case setConsoleMaxAge:
		ptr = &r.Policy.ConsoleMaxAge
	default:
		ptr = &r.Policy.ExpireWarning
	}
	*ptr = nil
	if value == "" {
		return nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d < 0 {
		return usagef("--set %s: a duration such as 2160h is expected (0 = no limit)", key)
	}
	n := int64(d / time.Second)
	*ptr = &n
	return nil
}

// ageWarnings are the warnings of the settings about a limit of the age
// (SPEC §31.9), by the key the API names.
var ageWarnings = map[string]string{"max_age": setMaxAge, "console_max_age": setConsoleMaxAge}

// writeAgeWarnings writes the warning of each limit of the age in force
// and returns the other warnings.
func writeAgeWarnings(w io.Writer, warnings []string) []string {
	var rest []string
	for _, x := range warnings {
		key, ok := ageWarnings[x]
		if !ok {
			rest = append(rest, x)
			continue
		}
		putf(w, "WARNING: %s is set; NIST SP 800-63B-4 advises against regular password changes: ask for a new password only when the current one may be known to someone else\n", key)
	}
	return rest
}
