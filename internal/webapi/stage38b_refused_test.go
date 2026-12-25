package webapi

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"aldap/internal/events"
)

// TestStage38b_RefusedClient: a call to the web API without the right token
// is an event that names the application and the source, never the call; a
// flood of them within a minute is one event with their number for a source,
// a client and a reason (SPEC §43.9).
func TestStage38b_RefusedClient(t *testing.T) {
	e := newEnv(t)
	wrong := strings.Repeat("x", 40)
	for range 5 {
		e.do(req{method: "GET", path: adminPrefix + "users/alice.adams", token: wrong, source: "192.0.2.7:4000"})
		e.do(req{method: strings.Repeat("M", 40), path: portalPrefix + "login", source: "[2001:db8::1]:4000", token: wrong})
		e.do(req{method: "GET", path: portalPrefix + "login", source: "[2001:db8::2]:4000", token: wrong}) // the same /64
		e.do(req{method: "GET", path: adminPrefix + "users/alice.adams", token: portalToken})
		e.do(req{method: "GET", path: adminPrefix + "users/alice.adams", token: adminToken, source: "198.51.100.9:4000"})
	}
	if n := len(e.ev.all()); n != 0 {
		t.Errorf("%d events before the end of the minute", n)
	}
	e.s.denials.Flush()
	got := make([]string, 0, 4)
	for _, ev := range e.ev.all() {
		if ev.Event != events.APIDenied || ev.Level != events.LevelMedium {
			t.Errorf("event %+v", ev)
		}
		got = append(got, fmt.Sprint(ev.Data["reason"], " ", ev.Data["method"], " ", ev.Data["path"], " ", ev.Data["token_name"], " ", ev.ClientIP, " ", ev.Data["count"]))
	}
	slices.Sort(got)
	peer, _, _ := strings.Cut(webSource, ":")
	want := []string{
		"forbidden_source GET " + adminPrefix + " panel 198.51.100.9 5",
		"unauthorized GET " + adminPrefix + " <nil> 192.0.2.7 5",
		"unauthorized " + strings.Repeat("M", 16) + " " + portalPrefix + " <nil> 2001:db8::1 10",
		"wrong_role GET " + adminPrefix + " page " + peer + " 5",
	}
	if !slices.Equal(got, want) {
		t.Errorf("events\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if all := strings.Join(got, " ") + e.logs.String(); strings.Contains(all, "alice") || strings.Contains(all, "xxxx") {
		t.Errorf("the events or the log name the call or the token:\n%s", all)
	}
}
