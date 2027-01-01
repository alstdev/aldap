//go:build integration

package main

// The recipients of data of people once their place changes (Stage 38j-3):
// what the console and aldapctl set counts for the applications of the
// console, a receiver of events that is closed gets nothing of its queue, and
// a reset of the values of the console names whom it closes.

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
)

// syslogOf is the log server of the configuration file, with a place or
// without one.
func syslogOf(place string) string {
	return "\n[events.syslog]\nenabled = true\nnetwork = \"tcp\"\naddress = \"127.0.0.1:1\"\nallow_plaintext = true\n" + place
}

// webhookValue is a webhook with a place as the settings of the console save
// it.
func webhookValue(name string) string {
	return fmt.Sprintf(`{"name":%q,"url":"http://127.0.0.1:1/in","data_location":"own","batch_size":100,"batch_interval":"2s","timeout":"5s","queue_size":100,"on_overflow":"drop_oldest","retry":{"max":3,"backoff":"1s","max_backoff":"5s"}}`, name)
}

// TestRecipients_PlaceOfTheConsole is TESTING.md 639: the place an
// administrator gives a recipient of the configuration file with the console
// counts like one of the file: applications are created, changed and removed
// as before, and their own places are still asked for.
func TestRecipients_PlaceOfTheConsole(t *testing.T) {
	own, none := config.PlaceOwn, ""
	const hook = "[[events.webhook]]\nname = \"siem\"\nurl = \"http://127.0.0.1:1/in\"\n"
	for _, tc := range []struct {
		name, file string
		set        []string
	}{
		{"the log server", syslogOf(""), []string{"events.syslog.data_location", `"own"`}},
		{"a webhook", hook, []string{"events.webhook", "[" + webhookValue("siem") + "]"}},
		{"the application itself", "", []string{"profile.app.data_location", `"own"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
			l := startLevels(t, "vault", everyGroup+fmt.Sprintf("console_apps = true\nconsole_listen = [%q]\n", addr), "console = \"edit\"\n")
			l.reloadFile(t, func(s string) string {
				if tc.file == "" {
					return appPlace("")(s)
				}
				return s + "\n" + tc.file
			})
			if l.closedAlert() == nil {
				t.Fatal("nothing is closed")
			}
			l.permitFor(t, l.sock, l.em)
			l.approve(t, tc.set...)
			if a := l.closedAlert(); a != nil {
				t.Fatalf("still closed: %+v", a)
			}
			title := "Another title"
			for name, patch := range map[string]api.AppPatch{"the title": {Title: &title}, "the place": {DataLocation: &own}} {
				status, raw := ipcCall(t, l.sock, http.MethodPatch, "/v1/profiles/app", patch, nil)
				want(t, name+" of an application of the file", status, raw, http.StatusNoContent, "")
			}
			status, raw := l.do(t, http.MethodPost, "apps", l.em, helpdeskRequest(addr), nil)
			want(t, "a new application", status, raw, http.StatusCreated, "")
			status, raw = ipcCall(t, l.sock, http.MethodPatch, "/v1/profiles/helpdesk", api.AppPatch{Title: &title}, nil)
			want(t, "the title of an application of the admin panel", status, raw, http.StatusNoContent, "")
			status, raw = ipcCall(t, l.sock, http.MethodPatch, "/v1/profiles/helpdesk", api.AppPatch{DataLocation: &none}, nil)
			want(t, "an application without a place", status, raw, http.StatusBadRequest, "")
			status, raw = ipcCall(t, l.sock, http.MethodDelete, "/v1/profiles/helpdesk", nil, nil)
			want(t, "the removal of an application", status, raw, http.StatusNoContent, "")
			if a := l.closedAlert(); a != nil {
				t.Errorf("closed after the changes: %+v", a)
			}
		})
	}
}

// TestRecipients_ClosedQueue is TESTING.md 640 on a real core: the receiver
// is busy, its queue fills, its place is taken away or its country is refused;
// it answers again and gets nothing. The event and the log of the server tell
// how many events were discarded and nothing of them.
func TestRecipients_ClosedQueue(t *testing.T) {
	const n = 7
	for name, place := range map[string]string{config.PlaceMissing: "", config.PlaceRefused: "data_location = \"RU\"\n", "taken_out": "out", "open": ownPlace} {
		t.Run(name, func(t *testing.T) {
			var busy atomic.Bool
			busy.Store(true)
			var got safeBuffer
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1); busy.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				_, _ = io.Copy(&got, r.Body)
			}))
			t.Cleanup(srv.Close)
			hook := func(place string) string {
				if place == "out" {
					return ""
				}
				return fmt.Sprintf("[[events.webhook]]\nname = \"siem\"\nurl = %q\nevents = [\"upstream_down\"]\nbatch_size = 2\nbatch_interval = \"1ms\"\n%s[events.webhook.retry]\nmax = 1000\nbackoff = \"10ms\"\nmax_backoff = \"20ms\"\n", srv.URL, place)
			}
			l := startLevels(t, "vault", "", "")
			l.reloadFile(t, func(s string) string { return s + "\n" + hook(ownPlace) })
			for i := range n {
				l.r.d.state.bus.Emit(events.Event{Event: events.UpstreamDown, Level: events.LevelMedium, Account: "alice.adams", Data: map[string]any{"server": fmt.Sprintf("ldaps://dc%d.example.org:636", i)}})
			}
			eventually(t, "the receiver refuses", func() bool { return calls.Load() > 1 })
			l.reloadFile(t, func(s string) string { return strings.Replace(s, hook(ownPlace), hook(place), 1) })
			busy.Store(false)
			if name == "open" || name == "taken_out" {
				eventually(t, "the queue at a receiver that is not closed", func() bool { return strings.Count(got.String(), `"event":"upstream_down"`) == n })
				if len(l.blocked(events.RecipientBlocked, "siem")) != 0 {
					t.Error("an event about a closed recipient")
				}
				return
			}
			e := l.nth(t, events.RecipientBlocked, "siem", 1)
			if e.Data["reason"] != name || e.Data["refused"] != float64(n) {
				t.Errorf("the event %+v", e.Data)
			}
			if r := l.recipient(t, config.RecipientEvents, "siem"); r.Refused != n {
				t.Errorf("the recipient %+v", r)
			}
			told := ""
			for line := range strings.Lines(l.r.logs.String()) {
				if strings.Contains(line, "the queued events of a receiver are discarded") {
					told += line
				}
			}
			if strings.Count(told, "\n") != 1 || !strings.Contains(told, fmt.Sprint(n)) || strings.Contains(told, "alice") || strings.Contains(told, "dc1") {
				t.Errorf("the log of the server: %q", told)
			}
			l.r.d.state.bus.Flush()
			if s := got.String(); s != "" {
				t.Errorf("the closed receiver got %s", s)
			}
		})
	}
}

// TestRecipients_ResetNamesThem is TESTING.md 643 on a real core: a reset of
// the values of the console names every recipient it closes and does nothing
// until that list is confirmed; afterwards exactly these are closed. The draft
// of the console that returns the keys to the file names the same ones.
func TestRecipients_ResetNamesThem(t *testing.T) {
	l := startLevels(t, "vault", everyGroup, "console = \"edit\"\n")
	l.reloadFile(t, func(s string) string {
		return appPlace("")(s) + syslogOf("") + "[[events.webhook]]\nname = \"siem\"\nurl = \"http://127.0.0.1:1/in\"\n[[events.webhook]]\nname = \"always\"\nurl = \"http://127.0.0.1:1/always\"\n"
	})
	l.permitFor(t, l.sock, l.em)
	l.approve(t, "events.syslog.data_location", `"own"`, "profile.app.data_location", `"own"`,
		"events.webhook", "["+webhookValue("siem")+","+webhookValue("new")+"]",
		"server.shutdown_timeout", `"40s"`)
	if a := l.closedAlert(); a != nil {
		t.Fatalf("closed before the reset: %+v", a)
	}
	reset := func(req api.ResetRequest) (int, api.ResetResult, string) {
		t.Helper()
		var out api.ResetResult
		status, raw := ipcCall(t, l.sock, http.MethodPost, "/v1/console/values/reset", req, &out)
		return status, out, raw
	}
	keysOf := func(in []api.ResetCloses) []string {
		out := make([]string, 0, len(in))
		for _, r := range in {
			out = append(out, r.Kind+" "+r.Name+" "+r.Key)
		}
		slices.Sort(out)
		return out
	}
	closes := []string{"app app profile.app.data_location", "events always events.webhook[1].data_location",
		"events siem events.webhook[0].data_location", "events syslog events.syslog.data_location"}
	status, check, raw := reset(api.ResetRequest{All: true, Check: true})
	want(t, "the check", status, raw, http.StatusOK, "")
	if !slices.Equal(keysOf(check.Closes), closes) || len(check.Keys) != 4 {
		t.Fatalf("the check names %v", check)
	}
	// Nothing is reset without the confirmation of exactly this list.
	status, one, raw := reset(api.ResetRequest{Keys: []string{"events.syslog.data_location"}, Check: true})
	want(t, "the check of one key", status, raw, http.StatusOK, "")
	if !slices.Equal(keysOf(one.Closes), []string{"events syslog events.syslog.data_location"}) {
		t.Errorf("the check of one key names %v", one)
	}
	for name, confirm := range map[string]string{"none": "", "of another list": one.Confirm} {
		status, _, raw = reset(api.ResetRequest{All: true, Confirm: confirm})
		want(t, "a confirmation "+name, status, raw, http.StatusConflict, "confirm")
		for _, r := range check.Closes {
			if !strings.Contains(raw, r.Key) {
				t.Errorf("the refusal does not name %s: %s", r.Key, raw)
			}
		}
	}
	var values []api.ConsoleValue
	status, raw = ipcCall(t, l.sock, http.MethodGet, "/v1/console/values", nil, &values)
	want(t, "the values", status, raw, http.StatusOK, "")
	if len(values) != 4 || l.closedAlert() != nil {
		t.Fatalf("reset without a confirmation: %s", raw)
	}
	// The draft that returns the keys names the same recipients and does not
	// apply; a key that closes nobody is reset without a question.
	for _, k := range check.Keys {
		status, raw = l.do(t, http.MethodPut, "draft", l.em, api.DraftValue{Key: k, Remove: true}, nil)
		want(t, "return "+k+" in the draft", status, raw, http.StatusOK, "")
	}
	var d api.DraftView
	status, raw = l.do(t, http.MethodGet, "draft", l.em, nil, &d)
	want(t, "the draft", status, raw, http.StatusOK, "")
	for _, r := range check.Closes {
		if !slices.ContainsFunc(d.Errors, func(i config.Issue) bool { return i.Path == r.Key }) {
			t.Errorf("the draft does not name %s: %+v", r.Key, d.Errors)
		}
	}
	if status, raw, _ := l.askChange(t, l.em, d.Digest); status/100 == 2 {
		t.Errorf("the draft that closes them is asked for: %s", raw)
	}
	status, _, raw = reset(api.ResetRequest{Keys: []string{"server.shutdown_timeout"}})
	want(t, "a key that closes nobody", status, raw, http.StatusOK, "")
	status, _, raw = reset(api.ResetRequest{All: true, Confirm: check.Confirm})
	want(t, "the confirmation of a list of more keys", status, raw, http.StatusConflict, "confirm")

	status, check, raw = reset(api.ResetRequest{All: true, Check: true})
	want(t, "the last check", status, raw, http.StatusOK, "")
	status, done, raw := reset(api.ResetRequest{All: true, Confirm: check.Confirm})
	want(t, "the reset", status, raw, http.StatusOK, "")
	if !slices.Equal(done.Keys, check.Keys) || len(done.Closes) != 0 {
		t.Errorf("the reset: %s", raw)
	}
	recipients := l.ctl.daemon().cfg.ClosedRecipients()
	closed := make([]string, 0, len(recipients))
	for _, r := range recipients {
		closed = append(closed, r.Kind+" "+r.Name+" "+r.ProblemKey())
	}
	slices.Sort(closed)
	if !slices.Equal(closed, closes) {
		t.Errorf("closed after the reset %v, named %v", closed, closes)
	}
	if status, _, raw = reset(api.ResetRequest{All: true}); status != http.StatusOK || !strings.Contains(raw, `"keys":[]`) {
		t.Errorf("a reset of nothing: %d %s", status, raw)
	}
}
