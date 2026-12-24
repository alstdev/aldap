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

// cliInactivity is the lock for inactivity behind the real API of the
// tests; it keeps the last query and the returns of access.
type cliInactivity struct {
	mu       sync.Mutex
	list     api.InactivityList
	last     api.InactivityQuery
	restored []string
}

func (f *cliInactivity) Inactivity(_ context.Context, q api.InactivityQuery) (api.InactivityList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = q
	if q.Account == "nobody" {
		return api.InactivityList{}, fmt.Errorf("account nobody: %w", api.ErrNotFound)
	}
	out := f.list
	out.Entries = []api.InactiveEntry{}
	for _, e := range f.list.Entries {
		if (q.Kind == "" || e.Kind == q.Kind) && (q.State == "" || e.State == q.State) && (q.Profile == "" || e.Profile == q.Profile) &&
			(q.Account == "" || e.Account == q.Account) {
			out.Entries = append(out.Entries, e)
		}
	}
	return out, nil
}

func (f *cliInactivity) InactivityRestore(_ context.Context, account, profile, _, source string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if account == "nobody" {
		return fmt.Errorf("%q is not locked for inactivity: %w", account, api.ErrNotFound)
	}
	f.restored = append(f.restored, account+"|"+profile+"|"+source)
	return nil
}

func (f *cliInactivity) query() api.InactivityQuery {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last
}

// TestInactivity_Cases: aldapctl inactivity lists the accounts and the
// accesses locked for inactivity or that lose access soon with the
// filters of the API (SPEC §34.3, §29.9).
func TestInactivity_Cases(t *testing.T) {
	soon, gone := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	f := &cliInactivity{list: api.InactivityList{On: true, Soon: 1, Locked: 2, Entries: []api.InactiveEntry{
		{Account: "o.koval", ID: "5f1c9e2a-4b7d-4c1e-9a3f-2d6b8e0c7a14", Kind: api.InactiveKindAccount, State: api.InactiveLocked, Date: &gone},
		{Account: "m.bondar", ID: "m.bondar", Kind: api.InactiveKindApp, Profile: "wiki", State: api.InactiveLocked, Date: &gone, Restore: "self"},
		{Account: "j.doe", Kind: api.InactiveKindApp, Profile: "chat", State: api.InactiveSoon, Date: &soon, Restore: "admin"},
	}}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Inactivity = f })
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
		query api.InactivityQuery
		rows  map[string]string
		lacks []string
	}{
		{"all", nil, api.InactivityQuery{}, map[string]string{
			"ACCOUNT":  "ID KIND PROFILE STATE DATE RESTORE",
			"o.koval":  "5f1c9e2a-4b7d-4c1e-9a3f-2d6b8e0c7a14 account - inactive_locked 2026-12-01T09:00:00Z -",
			"m.bondar": "m.bondar app wiki inactive_locked 2026-12-01T09:00:00Z self",
			"j.doe":    "- app chat inactive_soon 2026-12-28T09:00:00Z admin"}, nil},
		{"kind and state", []string{"--kind", "app", "--state", "inactive_locked"}, api.InactivityQuery{Kind: api.InactiveKindApp, State: api.InactiveLocked},
			map[string]string{"m.bondar": "m.bondar app wiki inactive_locked 2026-12-01T09:00:00Z self"}, []string{"o.koval", "j.doe"}},
		{"profile", []string{"--profile", "chat"}, api.InactivityQuery{Profile: "chat"},
			map[string]string{"j.doe": "- app chat inactive_soon 2026-12-28T09:00:00Z admin"}, []string{"o.koval", "m.bondar"}},
		{"account and within", []string{"o.koval", "--within", "168h"}, api.InactivityQuery{Account: "o.koval", Within: &week},
			map[string]string{"o.koval": "5f1c9e2a-4b7d-4c1e-9a3f-2d6b8e0c7a14 account - inactive_locked 2026-12-01T09:00:00Z -"}, []string{"j.doe"}},
	}
	for _, tc := range cases {
		out := run(0, append([]string{"inactivity"}, tc.args...)...)
		q, want := f.query(), tc.query
		if q.Account != want.Account || q.Kind != want.Kind || q.State != want.State || q.Profile != want.Profile ||
			(q.Within == nil) != (want.Within == nil) || (q.Within != nil && *q.Within != *want.Within) {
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
		if !strings.Contains(out, "every account: 1 lose access within the warning period, 2 lost access") {
			t.Errorf("%s: no counts\n%s", tc.name, out)
		}
	}
	if out := run(0, "inactivity", "--json"); !strings.Contains(out, `"state": "inactive_locked"`) || !strings.Contains(out, `"on": true`) ||
		!strings.Contains(out, `"locked": 2`) || !strings.Contains(out, `"restore": "self"`) {
		t.Errorf("--json:\n%s", out)
	}
	if out := run(0, "inactivity", "--kind", "account", "--state", "inactive_soon"); !strings.Contains(out, "no accounts match") {
		t.Errorf("empty list:\n%s", out)
	}
	if out := run(0, "inactivity", "a.lee"); !strings.Contains(out, "a.lee is not locked for inactivity and no lock is coming") {
		t.Errorf("an account without locks:\n%s", out)
	}

	// Values the API never takes are refused before it is asked.
	for _, args := range [][]string{{"--kind", "main"}, {"--state", "locked"}, {"--within", "-1h"}, {"--within", "87601h"}, {"a", "b"}} {
		before := f.query()
		run(exitUsage, append([]string{"inactivity"}, args...)...)
		if after := f.query(); after.Account != before.Account || after.Kind != before.Kind || after.State != before.State || after.Within != before.Within {
			t.Errorf("%v reached the API", args)
		}
	}
	if out := run(exitError, "inactivity", "nobody"); !strings.Contains(out, "not_found") && !strings.Contains(out, "nobody") {
		t.Errorf("unknown account:\n%s", out)
	}

	f.mu.Lock()
	f.list = api.InactivityList{Entries: []api.InactiveEntry{}}
	f.mu.Unlock()
	if out := run(0, "inactivity"); !strings.Contains(out, "no lock for inactivity is set") {
		t.Errorf("without a rule:\n%s", out)
	}

	// Without the lock (server.mode proxy) the API has no list.
	r = newRealAPIWith(t, func(*api.Options) {})
	if out := runApp(t, "", false, append(append([]string{}, r.conns(t)["ipc"]...), "inactivity")...); out.code != exitError ||
		!strings.Contains(out.stderr, "not_vault") {
		t.Errorf("without the lock: exit %d\n%s%s", out.code, out.stdout, out.stderr)
	}
}

// TestUserCommands_RestoreAccess: aldapctl user restore-access gives an
// account or its access to one application back after asking; the source
// is the CLI over the IPC socket (SPEC §34.4).
func TestUserCommands_RestoreAccess(t *testing.T) {
	f := &cliInactivity{}
	r := newRealAPIWith(t, func(o *api.Options) { o.Inactivity = f })
	conn := r.conns(t)["ipc"]
	for _, c := range []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
		want   string
	}{
		{"few", []string{"user", "restore-access", "--yes"}, exitUsage, "", "usage: aldapctl user restore-access <account> [<profile>]", ""},
		{"many", []string{"user", "restore-access", "a", "b", "c", "--yes"}, exitUsage, "", "usage: aldapctl user restore-access", ""},
		{"blank_profile", []string{"user", "restore-access", "o.koval", " ", "--yes"}, exitUsage, "", "the profile of the application is empty", ""},
		{"unconfirmed", []string{"user", "restore-access", "o.koval"}, exitAborted, "",
			"give back the account o.koval locked for inactivity; the time of inactivity counts again from now: not confirmed", ""},
		{"account", []string{"user", "restore-access", "o.koval", "--yes"}, exitOK, "the account o.koval is given back\n", "", "o.koval||cli"},
		{"app", []string{"user", "restore-access", "m.bondar", "wiki", "--yes"}, exitOK, "the access of m.bondar to the application wiki is given back\n", "", "m.bondar|wiki|cli"},
		{"not_locked", []string{"user", "restore-access", "nobody", "--yes"}, exitError, "", "not_found", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.mu.Lock()
			f.restored = nil
			f.mu.Unlock()
			res := runApp(t, "", false, append(append([]string{}, conn...), c.args...)...)
			if res.code != c.code || (c.stdout != "" && res.stdout != c.stdout) || !strings.Contains(res.stderr, c.stderr) {
				t.Fatalf("exit %d\nstdout %q\nstderr %q", res.code, res.stdout, res.stderr)
			}
			f.mu.Lock()
			got := strings.Join(f.restored, ";")
			f.mu.Unlock()
			if got != c.want {
				t.Fatalf("the core got %q, want %q", got, c.want)
			}
		})
	}
}

// cliInactiveSettings is the settings panel with the lock for
// inactivity: it shows the stored values and keeps the request.
type cliInactiveSettings struct {
	cliSettings
}

func (f *cliInactiveSettings) Settings() (api.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.withInactive(f.view()), nil
}

func (f *cliInactiveSettings) withInactive(s api.Settings) api.Settings {
	const day = int64(86400)
	a := api.InactivitySettings{ConfiguredAccountS: 180 * day, AccountS: 180 * day, ConfiguredWarningS: 14 * day, WarningS: 14 * day,
		MinS: day, MaxS: 3650 * day, MinWarningS: day, MaxWarningS: 90 * day}
	if o := f.stored.Policy; o != nil {
		if o.InactiveLockAfter != nil {
			a.AccountS = *o.InactiveLockAfter
		}
		if o.AppInactiveAfter != nil {
			a.AppS = *o.AppInactiveAfter
		}
		if o.InactiveWarning != nil {
			a.WarningS = *o.InactiveWarning
		}
	}
	s.Policy.Inactivity = a
	return s
}

func (f *cliInactiveSettings) SetSettings(req api.SettingsRequest, _, _ string) (api.Settings, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = &req
	if p := req.Policy; p != nil && p.InactiveWarning != nil && p.InactiveLockAfter != nil && *p.InactiveLockAfter > 0 && *p.InactiveWarning >= *p.InactiveLockAfter {
		return api.Settings{}, nil, fmt.Errorf("%w: vault.policy.inactive_warning: must be shorter than vault.policy.inactive_lock_after", api.ErrBadRequest)
	}
	f.stored = req
	return f.withInactive(f.view()), []string{"changed"}, nil
}

// TestSettingsCommands_Inactive: aldapctl settings shows the lock for
// inactivity with its bounds; settings set takes durations, 0 for off,
// an empty value for the configuration (SPEC §34.2).
func TestSettingsCommands_Inactive(t *testing.T) {
	f := &cliInactiveSettings{}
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
		"vault.policy.inactive_lock_after": "4320h0m0s configuration 0s = off, 24h0m0s-87600h0m0s",
		"vault.policy.app_inactive_after":  "0s (off) configuration 0s = off, 24h0m0s-87600h0m0s",
		"vault.policy.inactive_warning":    "336h0m0s configuration 0s = off, 24h0m0s-2160h0m0s",
	} {
		if got := settingRowOf(out, key); got != want {
			t.Errorf("settings: %s = %q, want %q\n%s", key, got, want, out)
		}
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
	q := set(0, "vault.policy.app_inactive_after=2160h", "vault.policy.inactive_warning=0")
	if q == nil || q.Policy == nil || q.Policy.AppInactiveAfter == nil || *q.Policy.AppInactiveAfter != 2160*3600 ||
		q.Policy.InactiveWarning == nil || *q.Policy.InactiveWarning != 0 || q.Policy.InactiveLockAfter != nil {
		t.Fatalf("request: %+v", q)
	}
	out = run(0, "settings")
	if got := settingRowOf(out, "vault.policy.app_inactive_after"); got != "2160h0m0s store 0s = off, 24h0m0s-87600h0m0s" {
		t.Errorf("after the change: %q\n%s", got, out)
	}
	if got := settingRowOf(out, "vault.policy.inactive_warning"); got != "0s (off) store 0s = off, 24h0m0s-2160h0m0s" {
		t.Errorf("the warning off: %q\n%s", got, out)
	}

	// A key not given keeps the stored value; an empty value goes back to
	// the file.
	q = set(0, "vault.policy.inactive_lock_after=0")
	if q.Policy.AppInactiveAfter == nil || q.Policy.InactiveLockAfter == nil || *q.Policy.InactiveLockAfter != 0 || q.Policy.InactiveWarning == nil {
		t.Errorf("request: %+v", q.Policy)
	}
	q = set(0, "vault.policy.app_inactive_after=", "vault.policy.inactive_warning=")
	if q.Policy.AppInactiveAfter != nil || q.Policy.InactiveWarning != nil || q.Policy.InactiveLockAfter == nil {
		t.Errorf("back to the configuration: %+v", q.Policy)
	}

	// A value that is not a duration never reaches the API; a warning the
	// API refuses names the key.
	for _, v := range []string{"vault.policy.inactive_lock_after=180", "vault.policy.app_inactive_after=-24h", "vault.policy.inactive_warning=two weeks"} {
		if q := set(exitUsage, v); q != nil {
			t.Errorf("%s reached the API", v)
		}
	}
	if out := run(exitError, "settings", "set", "--set", "vault.policy.inactive_lock_after=720h", "--set", "vault.policy.inactive_warning=720h", "--yes"); !strings.Contains(out, "vault.policy.inactive_warning") {
		t.Errorf("a warning the API refused:\n%s", out)
	}

	// Without the lock in the settings (server.mode proxy) the keys are
	// refused before the API is asked.
	g := &cliSettings{}
	r = newRealAPIWith(t, func(o *api.Options) { o.Settings = g })
	res := runApp(t, "", false, append(append([]string{}, r.conns(t)["ipc"]...), "settings", "set", "--set", "vault.policy.inactive_lock_after=720h", "--yes")...)
	if res.code != exitUsage || !strings.Contains(res.stderr, "the lock for inactivity is not kept here") || g.last != nil {
		t.Errorf("without the lock: %+v", res)
	}
}
