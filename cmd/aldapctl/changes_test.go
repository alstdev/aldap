package main

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/changes"
)

// fakeChanges is the log of values of the core for the CLI tests.
type fakeChanges struct {
	mu   sync.Mutex
	days int
	list []api.ValueChange
	got  []string
}

func (f *fakeChanges) ValueChanges(q changes.Query) (api.ValueChanges, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, fmt.Sprintf("%s|%s|%d", q.Field, q.Before, q.Limit))
	out := api.ValueChanges{Days: f.days, Entries: f.list}
	if len(out.Entries) > q.Limit {
		out.Entries, out.More = out.Entries[:q.Limit], true
	}
	return out, nil
}

// TestConfigChanges is TESTING.md 448 in the CLI: the values before and
// after a change, who made it and from where; a secret only says that it
// changed; the log is served over the IPC socket only.
func TestConfigChanges(t *testing.T) {
	f := &fakeChanges{days: 90, list: []api.ValueChange{
		{ID: "c3", Time: fixedNow.Add(-time.Minute), Key: "vault.policy.min_length", From: "14", To: "12", Origin: api.OriginFile, By: "ipc"},
		{ID: "c2", Time: fixedNow.Add(-time.Hour), Key: "notify.channels.ops.token", Secret: true, Origin: api.OriginConsole, By: "alice", IP: "192.0.2.10"},
		{ID: "c1", Time: fixedNow.Add(-time.Hour), Key: "vault.policy.breached_urls", From: `["https://lists.example.org/…"]`, To: `["https://lists.example.org/…"]`, Origin: api.OriginConsole, By: "bob\x1b[31m"},
	}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Values = f })
	c, err := newClient(connOpts{url: r.url, tokenFile: tokenFile(t), timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ConfigChanges(t.Context(), "", "", 0); err == nil || !strings.Contains(err.Error(), "ipc_only") {
		t.Errorf("over TCP with an admin token: %v", err)
	}
	if r.socket == "" {
		t.Skip("no IPC socket on this platform in the test")
	}
	run := func(want int, args ...string) cliResult {
		t.Helper()
		res := runApp(t, "", false, append([]string{"--socket", r.socket, "config", "changes"}, args...)...)
		if res.code != want {
			t.Fatalf("%v: exit %d (want %d) %+v", args, res.code, want, res)
		}
		return res
	}
	res := run(0)
	for _, want := range []string{"BEFORE", "AFTER", "vault.policy.min_length", "14", "12", "file", "ipc", "(secret)", "(changed)", "192.0.2.10", "a part that is not shown"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("the log lacks %q: %s", want, res.stdout)
		}
	}
	if strings.Contains(res.stdout, "\x1b") || strings.Contains(res.stderr, "--before") {
		t.Errorf("the log: %q %q", res.stdout, res.stderr)
	}
	if res = run(0, "vault.policy", "--limit", "2", "--before", "c9"); !strings.Contains(res.stderr, "--before c2") {
		t.Errorf("no way to the older records: %q", res.stderr)
	}
	if got := f.got[len(f.got)-1]; got != "vault.policy|c9|2" {
		t.Errorf("the core was asked for %q", got)
	}
	if res = run(0, "--json"); !strings.Contains(res.stdout, `"secret": true`) || !strings.Contains(res.stdout, `"days": 90`) {
		t.Errorf("json: %s", res.stdout)
	}
	run(exitUsage, "--limit", "501")
	f.list = nil
	if res = run(0); !strings.Contains(res.stdout, "no changes in the last 90 days") {
		t.Errorf("an empty log: %q", res.stdout)
	}
	f.days = 0
	if res = run(0); !strings.Contains(res.stdout, "privacy.change_values_days = 0") {
		t.Errorf("no log: %q", res.stdout)
	}
}
