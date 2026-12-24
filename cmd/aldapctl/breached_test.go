package main

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/vault"
)

// cliBreached is the state of the lists of breached passwords behind the
// real API of the tests.
type cliBreached struct {
	mu      sync.Mutex
	status  api.BreachedStatus
	updates int
}

func (f *cliBreached) BreachedStatus() api.BreachedStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *cliBreached) BreachedUpdate() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.status.Sources) == 0 {
		return fmt.Errorf("no list by link: %w", api.ErrNotFound)
	}
	f.updates++
	f.status.Updating = true
	return nil
}

// TestBreachedCommands: aldapctl breached status shows each list by its
// number and host, never the link; breached update asks first and starts
// the download (SPEC §31.8, §29.9).
func TestBreachedCommands(t *testing.T) {
	last := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	f := &cliBreached{status: api.BreachedStatus{Entries: 1500, Refresh: "168h0m0s", File: &api.BreachedFile{Entries: 1000, Size: 9000},
		Sources: []api.BreachedSource{
			{Index: 1, Host: "lists.example.org", LastSuccess: &last, LastAttempt: &last, Entries: 500, Size: 2_500_000},
			{Index: 2, Host: "mirror.example.org", LastAttempt: &last, Error: "tls"},
		}, Stale: true}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Breached = f })
	conn := r.conns(t)["ipc"]
	run := func(code int, args ...string) string {
		t.Helper()
		out := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if out.code != code {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, out.code, code, out.stdout, out.stderr)
		}
		return out.stdout + out.stderr
	}
	out := run(0, "breached", "status")
	for index, want := range map[string]string{"INDEX": "HOST LAST SUCCESS ENTRIES SIZE ERROR", "1": "lists.example.org 2026-12-09T04:00:00Z 500 2.4 MiB -",
		"2": "mirror.example.org never - - tls"} {
		if got := settingRowOf(out, index); got != want {
			t.Errorf("breached status: row %s = %q, want %q", index, got, want)
		}
	}
	for _, want := range []string{"list of the configuration file: 1000 entries, 8.8 KiB",
		"in force: 1500 different entries  refresh every 168h0m0s  entries of each list: all", "WARNING: a list by link is older"} {
		if !strings.Contains(out, want) {
			t.Errorf("breached status lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "https://") {
		t.Errorf("breached status shows a link:\n%s", out)
	}
	if out := run(0, "breached", "status", "--json"); !strings.Contains(out, `"host": "mirror.example.org"`) || !strings.Contains(out, `"error": "tls"`) {
		t.Errorf("breached status --json:\n%s", out)
	}

	if out := run(exitAborted, "breached", "update"); !strings.Contains(out, "--yes") || f.updates != 0 {
		t.Errorf("update without --yes: %d\n%s", f.updates, out)
	}
	if out := run(0, "breached", "update", "--yes"); f.updates != 1 || !strings.Contains(out, "download started") || !strings.Contains(out, "a download is running") {
		t.Errorf("update: %d\n%s", f.updates, out)
	}
	f.mu.Lock()
	f.status = api.BreachedStatus{Refresh: "168h0m0s", MaxEntries: 1000, Sources: []api.BreachedSource{}}
	f.mu.Unlock()
	if out := run(exitError, "breached", "update", "--yes"); !strings.Contains(out, "not_found") && !strings.Contains(out, "no list by link") {
		t.Errorf("update without a link:\n%s", out)
	}
	if out := run(0, "breached", "status"); !strings.Contains(out, "no lists by link") || !strings.Contains(out, "entries of each list: the first 1000") {
		t.Errorf("status without a link:\n%s", out)
	}
	f.mu.Lock()
	f.status = api.BreachedStatus{Off: true}
	f.mu.Unlock()
	if out := run(0, "breached", "status"); !strings.Contains(out, "off") || strings.Contains(out, "INDEX") {
		t.Errorf("status when off:\n%s", out)
	}

	// Without own passwords the API has no lists.
	r = newRealAPIWith(t, func(*api.Options) {})
	if out := runApp(t, "", false, append(append([]string{}, r.conns(t)["ipc"]...), "breached", "status")...); out.code != exitError {
		t.Errorf("without lists: exit %d\n%s%s", out.code, out.stdout, out.stderr)
	}
}

// Shown links of the settings fake: the API never gives a full link.
var cliShownLinks = []string{"https://lists.example.org/…", "https://mirror.example.org/…"}

// cliBreachedSettings is the settings panel with the lists by link: it
// shows the stored links as the controller does and keeps the request.
type cliBreachedSettings struct {
	cliSettings
	off bool
}

func (f *cliBreachedSettings) Settings() (api.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.withBreached(f.view()), nil
}

func (f *cliBreachedSettings) withBreached(s api.Settings) api.Settings {
	b := api.BreachedSettings{File: true, Off: f.off, ConfiguredURLs: cliShownLinks, ConfiguredRefreshS: 168 * 3600, URLs: cliShownLinks, RefreshS: 168 * 3600,
		MaxURLs: 16, MinRefreshS: 3600, MaxRefreshS: 8760 * 3600}
	if o := f.stored.Policy; o != nil {
		if o.BreachedURLs != nil {
			shown := make([]string, len(*o.BreachedURLs))
			for i, l := range *o.BreachedURLs {
				shown[i] = l
				if !strings.HasSuffix(l, "…") {
					shown[i] = "https://" + strings.SplitN(strings.TrimPrefix(l, "https://"), "/", 2)[0] + "/…"
				}
			}
			b.URLs = shown
			s.Policy.Stored.BreachedURLs = &shown
		}
		if o.BreachedRefresh != nil {
			b.RefreshS = *o.BreachedRefresh
		}
		if o.BreachedMaxEntries != nil {
			b.MaxEntries = *o.BreachedMaxEntries
		}
	}
	s.Policy.Breached = b
	return s
}

func (f *cliBreachedSettings) SetSettings(req api.SettingsRequest, _, _ string) (api.Settings, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = &req
	if p := req.Policy; p != nil && p.BreachedRefresh != nil && (*p.BreachedRefresh < 3600 || *p.BreachedRefresh > 8760*3600) {
		return api.Settings{}, nil, fmt.Errorf("%w: vault.policy.breached_refresh must be 1h-8760h", api.ErrBadRequest)
	}
	f.stored = req
	return f.withBreached(f.view()), []string{"changed"}, nil
}

// TestSettingsCommands_Breached: aldapctl settings shows the lists by
// link as the API shows them; settings set takes one link per --set, a
// shortened link only where it stands, and the interval as a duration.
func TestSettingsCommands_Breached(t *testing.T) {
	f := &cliBreachedSettings{}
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
		"vault.policy.breached_urls":        strings.Join(cliShownLinks, ",") + " configuration 0-16 links",
		"vault.policy.breached_refresh":     "168h0m0s configuration 1h0m0s-8760h0m0s",
		"vault.policy.breached_max_entries": "0 configuration 0 = all",
	} {
		if got := settingRowOf(out, key); got != want {
			t.Errorf("settings: %s = %q, want %q\n%s", key, got, want, out)
		}
	}
	if out := run(0, "settings", "--json"); !strings.Contains(out, `"max_urls": 16`) {
		t.Errorf("settings --json: %s", out)
	}

	const added = "https://new.example.org/lists/top.txt?key=Zx81"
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
	q := set(0, "vault.policy.breached_urls="+cliShownLinks[0], "vault.policy.breached_urls="+added, "vault.policy.breached_refresh=24h",
		"vault.policy.breached_max_entries=100000")
	if q == nil || q.Policy == nil || q.Policy.BreachedURLs == nil || !slices.Equal(*q.Policy.BreachedURLs, []string{cliShownLinks[0], added}) ||
		q.Policy.BreachedRefresh == nil || *q.Policy.BreachedRefresh != 86400 || q.Policy.BreachedMaxEntries == nil || *q.Policy.BreachedMaxEntries != 100000 {
		t.Fatalf("request: %+v", q)
	}
	out = run(0, "settings")
	if got := settingRowOf(out, "vault.policy.breached_urls"); got != cliShownLinks[0]+",https://new.example.org/… store 0-16 links" || strings.Contains(out, "Zx81") {
		t.Errorf("settings after the change: %q\n%s", got, out)
	}
	// A key not given keeps the stored value; the stored links go back as
	// the API shows them.
	q = set(0, "vault.policy.min_length=20")
	if q.Policy.BreachedURLs == nil || !slices.Equal(*q.Policy.BreachedURLs, []string{cliShownLinks[0], "https://new.example.org/…"}) || *q.Policy.BreachedRefresh != 86400 {
		t.Errorf("stored values not kept: %+v", q.Policy)
	}
	// An empty value goes back to the configuration; none keeps the file
	// alone; the links of the file as shown go back to the file.
	if q = set(0, "vault.policy.breached_urls="); q.Policy.BreachedURLs != nil || q.Policy.BreachedRefresh == nil {
		t.Errorf("back to the configuration: %+v", q.Policy)
	}
	if q = set(0, "vault.policy.breached_urls=none"); q.Policy.BreachedURLs == nil || len(*q.Policy.BreachedURLs) != 0 {
		t.Errorf("no link: %+v", q.Policy)
	}
	if q = set(0, "vault.policy.breached_urls="+cliShownLinks[0], "vault.policy.breached_urls="+cliShownLinks[1]); q.Policy.BreachedURLs != nil {
		t.Errorf("the links of the file: %+v", q.Policy)
	}
	if q = set(0, "vault.policy.breached_refresh=", "vault.policy.breached_max_entries="); q.Policy.BreachedRefresh != nil || q.Policy.BreachedMaxEntries != nil {
		t.Errorf("back to the configuration: %+v", q.Policy)
	}

	// Wrong values stop before anything is sent.
	many := make([]string, 0, 17)
	for i := range 17 {
		many = append(many, fmt.Sprintf("vault.policy.breached_urls=https://h%d.example.org/top.txt", i))
	}
	for _, values := range [][]string{
		{"vault.policy.breached_urls=" + cliShownLinks[1]},
		{"vault.policy.breached_urls=" + added, "vault.policy.breached_urls=https://other.example.org/…"},
		{"vault.policy.breached_urls=", "vault.policy.breached_urls=" + added},
		{"vault.policy.breached_urls=" + added, "vault.policy.breached_urls=none"},
		{"vault.policy.breached_urls=none", "vault.policy.breached_urls=" + added},
		many,
		{"vault.policy.breached_refresh=a week"}, {"vault.policy.breached_max_entries=all"},
	} {
		if q := set(exitUsage, values...); q != nil {
			t.Errorf("%v sent %+v", values, q)
		}
	}
	if out := run(exitError, "settings", "set", "--set", "vault.policy.breached_refresh=30m", "--yes"); !strings.Contains(out, "breached_refresh must be") {
		t.Errorf("a refused interval: %s", out)
	}

	// The file turns the comparison off: no keys.
	f.mu.Lock()
	f.off, f.stored = true, api.SettingsRequest{Policy: &vault.PolicyOverride{}}
	f.mu.Unlock()
	if out := run(0, "settings"); strings.Contains(out, "breached_") {
		t.Errorf("settings when off:\n%s", out)
	}
	if q := set(exitUsage, "vault.policy.breached_refresh=24h"); q != nil {
		t.Errorf("a key that is off sent %+v", q)
	}
}
