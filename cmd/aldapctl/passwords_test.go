package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/api"
)

// cliAges is the list of the age of passwords behind the real API of the
// tests; it keeps the last query.
type cliAges struct {
	mu   sync.Mutex
	list api.PasswordExpiryList
	last api.ExpiryQuery
}

func (f *cliAges) PasswordExpiry(_ context.Context, q api.ExpiryQuery) (api.PasswordExpiryList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = q
	if q.Account == "nobody" {
		return api.PasswordExpiryList{}, fmt.Errorf("account nobody: %w", api.ErrNotFound)
	}
	out := f.list
	out.Passwords = nil
	for _, e := range f.list.Passwords {
		if (q.Kind == "" || e.Kind == q.Kind) && (q.Account == "" || e.Account == q.Account) {
			out.Passwords = append(out.Passwords, e)
		}
	}
	if out.Passwords == nil {
		out.Passwords = []api.PasswordExpiry{}
	}
	return out, nil
}

func (f *cliAges) query() api.ExpiryQuery {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last
}

// TestPasswordsExpiry_Cases: aldapctl passwords expiry lists the passwords
// whose age ends soon or ended with the filters of the API, never a
// password (SPEC §31.9, §29.9).
func TestPasswordsExpiry_Cases(t *testing.T) {
	soon, gone := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	f := &cliAges{list: api.PasswordExpiryList{On: true, Expiring: 1, Expired: 1, MustChange: 1, Passwords: []api.PasswordExpiry{
		{Account: "o.koval", ID: "5f1c9e2a-4b7d-4c1e-9a3f-2d6b8e0c7a14", Kind: api.AgeKindApp, Profile: "wiki", State: api.AgeExpired, Date: &gone},
		{Account: "j.doe", Kind: api.AgeKindMain, State: api.AgeDate, Date: &soon},
		{Account: "m.bondar", ID: "m.bondar", Kind: api.AgeKindApp, Profile: "chat", State: api.AgeMustChange},
	}}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Ages = f })
	conn := r.conns(t)["ipc"]
	run := func(code int, args ...string) string {
		t.Helper()
		out := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if out.code != code {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, out.code, code, out.stdout, out.stderr)
		}
		return out.stdout + out.stderr
	}
	week := 168 * time.Hour
	cases := []struct {
		name  string
		args  []string
		query api.ExpiryQuery
		rows  map[string]string
		lacks []string
	}{
		{"all", nil, api.ExpiryQuery{}, map[string]string{
			"ACCOUNT": "ID KIND PROFILE STATE DATE", "o.koval": "5f1c9e2a-4b7d-4c1e-9a3f-2d6b8e0c7a14 app wiki expired 2026-12-01T09:00:00Z",
			"j.doe": "- main - date 2026-12-20T09:00:00Z", "m.bondar": "m.bondar app chat must_change -"}, nil},
		{"kind", []string{"--kind", "main"}, api.ExpiryQuery{Kind: api.AgeKindMain}, map[string]string{"j.doe": "- main - date 2026-12-20T09:00:00Z"}, []string{"o.koval", "m.bondar"}},
		{"account and within", []string{"o.koval", "--within", "168h"}, api.ExpiryQuery{Account: "o.koval", Within: &week},
			map[string]string{"o.koval": "5f1c9e2a-4b7d-4c1e-9a3f-2d6b8e0c7a14 app wiki expired 2026-12-01T09:00:00Z"}, []string{"j.doe"}},
	}
	for _, tc := range cases {
		out := run(0, append([]string{"passwords", "expiry"}, tc.args...)...)
		q := f.query()
		if q.Account != tc.query.Account || q.Kind != tc.query.Kind || (q.Within == nil) != (tc.query.Within == nil) ||
			(q.Within != nil && *q.Within != *tc.query.Within) {
			t.Errorf("%s: the API was asked %+v", tc.name, q)
		}
		for key, want := range tc.rows {
			if got := settingRowOf(out, key); got != want {
				t.Errorf("%s: row %s = %q, want %q\n%s", tc.name, key, got, want, out)
			}
		}
		for _, key := range tc.lacks {
			if settingRowOf(out, key) != "" {
				t.Errorf("%s: %s is listed\n%s", tc.name, key, out)
			}
		}
		if !strings.Contains(out, "every account: 1 expire within the warning period, 1 expired, 1 must be changed") {
			t.Errorf("%s: no counts\n%s", tc.name, out)
		}
		if got := strings.Contains(out, "must_change: the password must be changed before its next use"); got != (settingRowOf(out, "m.bondar") != "") {
			t.Errorf("%s: the note of must_change shown %v\n%s", tc.name, got, out)
		}
	}
	if out := run(0, "passwords", "expiry", "--json"); !strings.Contains(out, `"state": "expired"`) || !strings.Contains(out, `"on": true`) ||
		!strings.Contains(out, `"must_change": 1`) || !strings.Contains(out, `"id": "m.bondar"`) {
		t.Errorf("--json:\n%s", out)
	}
	if out := run(0, "passwords", "expiry", "--kind", "console"); !strings.Contains(out, "no passwords match") {
		t.Errorf("empty list:\n%s", out)
	}

	// Values the API never takes are refused before it is asked.
	for _, args := range [][]string{{"--kind", "admin"}, {"--within", "-1h"}, {"--within", "87601h"}, {"a", "b"}} {
		before := f.query()
		run(exitUsage, append([]string{"passwords", "expiry"}, args...)...)
		if f.query() != before {
			t.Errorf("%v reached the API", args)
		}
	}
	if out := run(exitError, "passwords", "expiry", "nobody"); !strings.Contains(out, "not_found") && !strings.Contains(out, "nobody") {
		t.Errorf("unknown account:\n%s", out)
	}

	f.mu.Lock()
	f.list = api.PasswordExpiryList{Passwords: []api.PasswordExpiry{}}
	f.mu.Unlock()
	if out := run(0, "passwords", "expiry"); !strings.Contains(out, "no limit of the age of passwords is set") {
		t.Errorf("without a limit:\n%s", out)
	}

	// Without own passwords the API has no list.
	r = newRealAPIWith(t, func(*api.Options) {})
	if out := runApp(t, "", false, append(append([]string{}, r.conns(t)["ipc"]...), "passwords", "expiry")...); out.code != exitError {
		t.Errorf("without own passwords: exit %d\n%s%s", out.code, out.stdout, out.stderr)
	}
}

// cliAgeSettings is the settings panel with the age of passwords: it
// shows the stored limits and keeps the request.
type cliAgeSettings struct {
	cliSettings
}

func (f *cliAgeSettings) Settings() (api.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.withAge(f.view()), nil
}

func (f *cliAgeSettings) withAge(s api.Settings) api.Settings {
	const day = int64(86400)
	a := api.AgeSettings{ConfiguredWarningS: 14 * day, WarningS: 14 * day, MinMaxS: day, MaxMaxS: 3650 * day, MinWarningS: day, MaxWarningS: 90 * day}
	if o := f.stored.Policy; o != nil {
		if o.MaxAge != nil {
			a.MaxS = *o.MaxAge
		}
		if o.ConsoleMaxAge != nil {
			a.ConsoleMaxS = *o.ConsoleMaxAge
		}
		if o.ExpireWarning != nil {
			a.WarningS = *o.ExpireWarning
		}
	}
	s.Policy.Age = a
	s.Policy.Warnings = []string{}
	if a.MaxS > 0 {
		s.Policy.Warnings = append(s.Policy.Warnings, "max_age")
	}
	if a.ConsoleMaxS > 0 {
		s.Policy.Warnings = append(s.Policy.Warnings, "console_max_age")
	}
	return s
}

func (f *cliAgeSettings) SetSettings(req api.SettingsRequest, _, _ string) (api.Settings, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = &req
	if p := req.Policy; p != nil && p.MaxAge != nil && *p.MaxAge > 0 && *p.MaxAge < 86400 {
		return api.Settings{}, nil, fmt.Errorf("%w: vault.policy.max_age: must be 0 (no limit) or between 24h0m0s and 87600h0m0s", api.ErrBadRequest)
	}
	f.stored = req
	return f.withAge(f.view()), []string{"changed"}, nil
}

// TestSettingsCommands_Age: aldapctl settings shows the limits of the
// age with their bounds and warns while a limit is on; settings set
// takes them as durations, 0 for no limit.
func TestSettingsCommands_Age(t *testing.T) {
	f := &cliAgeSettings{}
	r := newRealAPIWith(t, func(o *api.Options) { o.Settings = f })
	conn := r.conns(t)["ipc"]
	run := func(code int, args ...string) string {
		t.Helper()
		out := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if out.code != code {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, out.code, code, out.stdout, out.stderr)
		}
		return out.stdout + out.stderr
	}
	out := run(0, "settings")
	for key, want := range map[string]string{
		"vault.policy.max_age":         "0s (none) configuration 0s = none, 24h0m0s-87600h0m0s",
		"vault.policy.console_max_age": "0s (none) configuration 0s = none, 24h0m0s-87600h0m0s",
		"vault.policy.expire_warning":  "336h0m0s configuration 24h0m0s-2160h0m0s",
	} {
		if got := settingRowOf(out, key); got != want {
			t.Errorf("settings: %s = %q, want %q\n%s", key, got, want, out)
		}
	}
	if strings.Contains(out, "NIST") {
		t.Errorf("a warning without a limit:\n%s", out)
	}

	set := func(code int, values ...string) *api.SettingsRequest {
		t.Helper()
		f.mu.Lock()
		f.last = nil
		f.mu.Unlock()
		args := make([]string, 0, 2*len(values)+3)
		args = append(args, "settings", "set")
		for _, v := range values {
			args = append(args, "--set", v)
		}
		run(code, append(args, "--yes")...)
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.last
	}
	q := set(0, "vault.policy.max_age=2160h", "vault.policy.expire_warning=720h")
	if q == nil || q.Policy == nil || q.Policy.MaxAge == nil || *q.Policy.MaxAge != 2160*3600 || q.Policy.ExpireWarning == nil ||
		*q.Policy.ExpireWarning != 720*3600 || q.Policy.ConsoleMaxAge != nil {
		t.Fatalf("request: %+v", q)
	}
	out = run(0, "settings")
	if got := settingRowOf(out, "vault.policy.max_age"); got != "2160h0m0s store 0s = none, 24h0m0s-87600h0m0s" {
		t.Errorf("after the change: %q\n%s", got, out)
	}
	if !strings.Contains(out, "WARNING: vault.policy.max_age is set; NIST SP 800-63B-4") || strings.Contains(out, "WARNING: vault.policy.console_max_age") ||
		strings.Contains(out, "outside the recommended bounds") {
		t.Errorf("the warning of the limit:\n%s", out)
	}

	// A key not given keeps the stored value; 0 turns a limit off over the
	// file and an empty value goes back to it.
	q = set(0, "vault.policy.console_max_age=0")
	if q.Policy.MaxAge == nil || *q.Policy.MaxAge != 2160*3600 || q.Policy.ConsoleMaxAge == nil || *q.Policy.ConsoleMaxAge != 0 {
		t.Errorf("request: %+v", q.Policy)
	}
	q = set(0, "vault.policy.max_age=", "vault.policy.expire_warning=")
	if q.Policy.MaxAge != nil || q.Policy.ExpireWarning != nil || q.Policy.ConsoleMaxAge == nil {
		t.Errorf("back to the configuration: %+v", q.Policy)
	}

	// A value that is not a duration never reaches the API; one out of
	// bounds is refused by it.
	for _, v := range []string{"vault.policy.max_age=90", "vault.policy.max_age=-24h", "vault.policy.expire_warning=two weeks"} {
		if q := set(exitUsage, v); q != nil {
			t.Errorf("%s reached the API", v)
		}
	}
	if out := run(exitError, "settings", "set", "--set", "vault.policy.max_age=1h", "--yes"); !strings.Contains(out, "vault.policy.max_age") {
		t.Errorf("a limit the API refused:\n%s", out)
	}
}

// cliOnSignInSettings is the settings panel with the lists of breached
// passwords and what a sign-in with one does: the file sets file, the
// store keeps warn or off and the API refuses a change while the file
// sets must_change.
type cliOnSignInSettings struct {
	cliSettings
	file string
}

func (f *cliOnSignInSettings) Settings() (api.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.withOnSignIn(f.view()), nil
}

func (f *cliOnSignInSettings) withOnSignIn(s api.Settings) api.Settings {
	b := api.BreachedSettings{File: true, ConfiguredOnSignIn: f.file, OnSignIn: f.file}
	if o := f.stored.Policy; o != nil && o.BreachedOnSignIn != nil && f.file != "must_change" {
		b.OnSignIn = *o.BreachedOnSignIn
	}
	s.Policy.Breached = b
	return s
}

func (f *cliOnSignInSettings) SetSettings(req api.SettingsRequest, _, _ string) (api.Settings, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = &req
	if p := req.Policy; p != nil && p.BreachedOnSignIn != nil && f.file == "must_change" {
		return api.Settings{}, nil, fmt.Errorf("%w: vault.policy.breached_on_sign_in = \"must_change\" in the file: the admin panel cannot change it", api.ErrBadRequest)
	}
	f.stored = req
	return f.withOnSignIn(f.view()), []string{"changed"}, nil
}

// TestSettingsCommands_OnSignIn: aldapctl settings shows what a sign-in
// with a breached password does and where it comes from; settings set
// takes warn or off, an empty value goes back to the file, and
// must_change is set only in the file.
func TestSettingsCommands_OnSignIn(t *testing.T) {
	f := &cliOnSignInSettings{file: "warn"}
	r := newRealAPIWith(t, func(o *api.Options) { o.Settings = f })
	conn := r.conns(t)["ipc"]
	run := func(code int, args ...string) string {
		t.Helper()
		out := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if out.code != code {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, out.code, code, out.stdout, out.stderr)
		}
		return out.stdout + out.stderr
	}
	const key = "vault.policy.breached_on_sign_in"
	if got := settingRowOf(run(0, "settings"), key); got != "warn configuration warn, off; must_change only in the configuration" {
		t.Errorf("settings: %q", got)
	}
	set := func(code int, values ...string) *api.SettingsRequest {
		t.Helper()
		f.mu.Lock()
		f.last = nil
		f.mu.Unlock()
		args := make([]string, 0, 2*len(values)+3)
		args = append(args, "settings", "set")
		for _, v := range values {
			args = append(args, "--set", v)
		}
		run(code, append(args, "--yes")...)
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.last
	}
	q := set(0, key+"=off")
	if q == nil || q.Policy == nil || q.Policy.BreachedOnSignIn == nil || *q.Policy.BreachedOnSignIn != "off" {
		t.Fatalf("request: %+v", q)
	}
	if got := settingRowOf(run(0, "settings"), key); got != "off store warn, off; must_change only in the configuration" {
		t.Errorf("after the change: %q", got)
	}
	// Another key keeps the stored value; an empty value goes back to the
	// file.
	q = set(0, "vault.policy.history=3")
	if q.Policy == nil || q.Policy.BreachedOnSignIn == nil || *q.Policy.BreachedOnSignIn != "off" {
		t.Errorf("the stored value is dropped: %+v", q.Policy)
	}
	q = set(0, key+"=")
	if q.Policy == nil || q.Policy.BreachedOnSignIn != nil {
		t.Errorf("back to the configuration: %+v", q.Policy)
	}
	// Values the store never keeps do not reach the API.
	for _, v := range []string{"must_change", "block", "WARN"} {
		if q := set(exitUsage, key+"="+v); q != nil {
			t.Errorf("%s reached the API", v)
		}
	}

	// The file asks for a change at once: shown, not changed here.
	f.mu.Lock()
	f.file = "must_change"
	f.mu.Unlock()
	if got := settingRowOf(run(0, "settings"), key); got != "must_change configuration must_change in the configuration: not changed here" {
		t.Errorf("settings with the file: %q", got)
	}
	if out := run(exitError, "settings", "set", "--set", key+"=off", "--yes"); !strings.Contains(out, key) {
		t.Errorf("a change the API refused:\n%s", out)
	}

	// Without the lists of breached passwords there is no key.
	g := &cliSettings{}
	r = newRealAPIWith(t, func(o *api.Options) { o.Settings = g })
	out := runApp(t, "", false, append(append([]string{}, r.conns(t)["ipc"]...), "settings")...)
	if settingRowOf(out.stdout, key) != "" {
		t.Errorf("a key without the comparison:\n%s", out.stdout)
	}
	if out := runApp(t, "", false, append(append([]string{}, r.conns(t)["ipc"]...), "settings", "set", "--set", key+"=off", "--yes")...); out.code != exitUsage {
		t.Errorf("set without the comparison: exit %d", out.code)
	}
}
