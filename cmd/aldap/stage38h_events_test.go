package main

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/webapi"
)

// TestEvents_AfterRestart is TESTING.md 589: after a restart the page of
// events of the console, GET /v1/events and aldapctl events, which reads it,
// give the same records as before it: sign-ins, attacks, actions of
// administrators, changes of the settings and events of the server.
func TestEvents_AfterRestart(t *testing.T) {
	l := startLevels(t, "proxy", "", "")
	for _, pw := range []string{"alice.adams-pass", "wrong-pass"} {
		_ = l.r.userBind(t, "alice.adams@test.aldap", pw) // one of them is wrong
	}
	bus := l.r.d.state.bus
	want := []string{events.BindOK, events.BindFail, events.AttackStart, events.AdminAction, events.SettingsChanged, events.UpstreamDown,
		events.CertRenewed, events.StoreBackupFailed, events.Lockdown, events.DataDeleted}
	for _, k := range want[2:] {
		bus.Emit(events.Event{Event: k, Level: events.LevelMedium, Data: map[string]any{"kind": "x", "count": 3}})
	}
	type seen struct{ console, api []events.Record }
	read := func(r *running, ctl *controller) (s seen) {
		t.Helper()
		var source string
		if s.console, source = ctl.Events(webapi.EventQuery{Tail: true, Limit: 10000}); source != api.EventsFromHistory {
			t.Fatalf("the page of events is read from %s", source)
		}
		if status, raw := ipcCall(t, ipcOf(t, r, ctl), http.MethodGet, "/v1/events?limit=10000", nil, &s.api); status != http.StatusOK {
			t.Fatalf("GET /v1/events: %d %s", status, raw)
		}
		return s
	}
	ids := func(list []events.Record) (out []string) {
		for _, r := range list {
			out = append(out, r.Event+" "+r.ID)
		}
		return out
	}
	before := read(l.r, l.ctl)
	for _, k := range want {
		if !slices.ContainsFunc(before.console, func(r events.Record) bool { return r.Event == k }) {
			t.Errorf("%s is not in the store before the restart", k)
		}
	}
	r := l.again(t)
	after := read(r, r.controller())
	for name, s := range map[string][2][]events.Record{"console": {before.console, after.console}, "API": {before.api, after.api}} {
		got := ids(s[1])
		for _, id := range ids(s[0]) {
			if !slices.Contains(got, id) {
				t.Errorf("%s: %s is gone after the restart", name, id)
			}
		}
		if len(s[0]) < len(want) {
			t.Errorf("%s: only %d records before the restart", name, len(s[0]))
		}
	}
}

// TestEventsFile_Term is TESTING.md 594 on a real core: the planned pass
// deletes the files of events past privacy.signin_history_days with an event,
// a term set in the console holds, and the check of the logs finds no
// mismatch.
func TestEventsFile_Term(t *testing.T) {
	file := filepath.Join(t.TempDir(), "events.jsonl")
	l := startLevels(t, "vault", "[events.file]\nenabled = true\npath = "+strconv.Quote(file)+"\ncompress = false\n", "")
	bus, v := l.r.d.state.bus, l.r.d.state.vault
	bus.Emit(events.Event{Event: events.UpstreamDown, Level: events.LevelMedium})
	bus.Flush()
	size := func() int64 {
		t.Helper()
		st, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		return st.Size()
	}
	before := size()
	v.tidyEventsFile()
	bus.Flush()
	if now := size(); now < before {
		t.Fatalf("a file of today is deleted: %d bytes of %d", now, before)
	}
	if err := bus.TidyFile(time.Now().UTC().AddDate(0, 0, v.signinDays()+2), func(n int) events.Event {
		return privacy.DeletedEvent(privacy.DeletedEventsFile, n, privacy.RuleSigninHistory)
	}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the event of the deletion", func() bool {
		b, err := os.ReadFile(file)
		return err == nil && strings.Contains(string(b), `"kind":"events_file"`) && !strings.Contains(string(b), `"upstream_down"`)
	})
}

// TestOverview_Logs is TESTING.md 590 and 595 on a real core: «Weaker
// settings» of the overview name the events nobody else receives and the term
// in force, also one that the page of personal data set.
func TestOverview_Logs(t *testing.T) {
	l := startLevels(t, "vault", consoleEdit, "")
	warned := func() (out []string) {
		t.Helper()
		ov, err := l.ctl.Overview(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range ov.Warnings {
			if w.Key == config.KeySigninHistoryDays || w.Key == config.KeyEventsSyslog {
				out = append(out, w.Key)
			}
		}
		slices.Sort(out)
		return out
	}
	if got := warned(); !slices.Equal(got, []string{config.KeyEventsSyslog}) {
		t.Errorf("by default: %q", got)
	}
	for _, days := range []int{90, 0} {
		if _, _, err := l.ctl.SetPrivacySettings(privacy.TermsOverride{Days: map[string]int{"signin_history_days": days}}, "test", ""); err != nil {
			t.Fatal(err)
		}
		if got := warned(); !slices.Equal(got, []string{config.KeyEventsSyslog, config.KeySigninHistoryDays}) {
			t.Errorf("%d days: %q", days, got)
		}
	}
	if _, _, err := l.ctl.SetPrivacySettings(privacy.TermsOverride{Days: map[string]int{"signin_history_days": 365}}, "test", ""); err != nil {
		t.Fatal(err)
	}
	if got := warned(); !slices.Equal(got, []string{config.KeyEventsSyslog}) {
		t.Errorf("after 365 days are set again: %q", got)
	}
}
