package main

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/signin"
)

// fakeSignins is the sign-in history of the core for the CLI tests.
type fakeSignins struct {
	mu   sync.Mutex
	kept bool
	got  []signin.Query
}

func (f *fakeSignins) PrepareSignins(_ context.Context, q signin.Query) (signin.Query, error) {
	return q, nil
}

func (f *fakeSignins) FindSignins(q signin.Query) ([]events.Record, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, q)
	if !f.kept {
		return nil, false, nil
	}
	return []events.Record{{Schema: events.SchemaID, TS: "2026-12-20T09:00:00Z", Event: events.BindFail, Level: events.LevelMedium,
		Profile: "app", ClientIP: "192.0.2.10", Account: "jdoe", Reason: "invalid_credentials"}}, true, nil
}

func (f *fakeSignins) last() signin.Query {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.got) == 0 {
		return signin.Query{}
	}
	return f.got[len(f.got)-1]
}

// TestEvents_SigninSelection runs aldapctl events with a selection
// against internal/api: the flags reach the history, its records print
// without a sequence number, and an answer from the buffer is noted.
func TestEvents_SigninSelection(t *testing.T) {
	h := &fakeSignins{kept: true}
	r := newRealAPIWith(t, func(o *api.Options) { o.SigninHistory = h })
	r.emitSample()
	conn := []string{"--url", r.url, "--token-file", tokenFile(t)}
	run := func(want int, args ...string) cliResult {
		t.Helper()
		res := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if res.code != want {
			t.Fatalf("%v: exit %d (want %d) stderr %s", args, res.code, want, res.stderr)
		}
		return res
	}

	// 7d counts back from the real clock, so the end of the time is not a
	// fixed day either.
	until := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	res := run(0, "events", "--account", "jdoe", "--address", "192.0.2.0/24", "--app", "app", "--result", "fail",
		"--since", "7d", "--until", until.Format(time.RFC3339), "--limit", "5", "--types", "bind_fail")
	if res.stdout != "2026-12-20T09:00:00Z bind_fail medium profile=app ip=192.0.2.10 account=jdoe reason=invalid_credentials\n" || res.stderr != "" {
		t.Errorf("history: stdout %q stderr %q", res.stdout, res.stderr)
	}
	q := h.last()
	if !slices.Equal(q.Accounts, []string{"jdoe"}) || q.Address != netip.MustParsePrefix("192.0.2.0/24") || q.App != "app" || q.Result != "fail" ||
		q.Limit != 5 || !slices.Equal(q.Types, []string{"bind_fail"}) || !q.Until.Equal(until) ||
		until.Sub(q.Since).Round(time.Hour) != 7*24*time.Hour-time.Hour {
		t.Errorf("query: %+v", q)
	}

	h.mu.Lock()
	h.kept = false
	h.mu.Unlock()
	res = run(0, "--account", "jdoe", "events")
	if !strings.Contains(res.stdout, "bind_fail") || !strings.Contains(res.stdout, "#1 ") || !strings.Contains(res.stderr, "no sign-in history is kept") {
		t.Errorf("buffer: stdout %q stderr %q", res.stdout, res.stderr)
	}
	res = run(0, "events", "--result", "ok", "--json")
	if res.stdout != "" || !strings.Contains(res.stderr, "no sign-in history is kept") {
		t.Errorf("buffer json: stdout %q stderr %q", res.stdout, res.stderr)
	}
	if res = run(0, "events", "--types", "bind_fail"); strings.Contains(res.stderr, "history") || !strings.Contains(res.stdout, "bind_fail") {
		t.Errorf("no selection: stdout %q stderr %q", res.stdout, res.stderr)
	}
	if res = run(exitError, "events", "--since", "yesterday"); !strings.Contains(res.stderr, "since must be") {
		t.Errorf("bad since: %s", res.stderr)
	}
}

// TestEvents_SelectionUsage covers the refused combinations of aldapctl
// events: each is a usage error before any call.
func TestEvents_SelectionUsage(t *testing.T) {
	f := newFakeAPI(t)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"since_seq", []string{"events", "--since", "42"}, "--after N"},
		{"follow", []string{"events", "--follow", "--account", "jdoe"}, "--follow streams new events"},
		{"after", []string{"events", "--after", "3", "--app", "app"}, "--after does not go with"},
		{"empty", []string{"events", "--account", " "}, "--account needs a value"},
		{"no_value", []string{"events", "--account"}, "flag needs an argument"},
		{"elsewhere", []string{"locks", "--app", "app"}, "does not apply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := f.run(t, "", false, tc.args...)
			if r.code != exitUsage || !strings.Contains(r.stderr, tc.want) {
				t.Errorf("exit %d stderr %q; want %d %q", r.code, r.stderr, exitUsage, tc.want)
			}
		})
	}
	if q := f.calls("GET /v1/events"); len(q) != 0 {
		t.Errorf("calls: %+v", q)
	}
	r := f.run(t, "", false, "events", "--after", "41")
	if q := f.calls("GET /v1/events"); r.code != 0 || len(q) != 1 || q[0].query != "after=41" {
		t.Errorf("after: exit %d %+v", r.code, q)
	}
}

// TestParseLine_Account keeps --account a mark of lock and unlock and a
// name in events, wherever it stands on the line.
func TestParseLine_Account(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		words []string
		mark  bool
		name2 string
	}{
		{"lock", []string{"lock", "--account", "192.0.2.1", "--for", "1h"}, []string{"lock", "192.0.2.1"}, true, ""},
		{"unlock_first", []string{"--account", "unlock", "jdoe"}, []string{"unlock", "jdoe"}, true, ""},
		{"events", []string{"events", "--account", "jdoe"}, []string{"events"}, false, "jdoe"},
		{"events_first", []string{"--account", "jdoe", "events"}, []string{"events"}, false, "jdoe"},
		{"events_equals", []string{"events", "--account=jdoe"}, []string{"events"}, false, "jdoe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, words, _, err := parseLine(tc.args)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(words, tc.words) || o.account != tc.mark || o.accountName != tc.name2 {
				t.Errorf("words %v account %v name %q", words, o.account, o.accountName)
			}
		})
	}
}
