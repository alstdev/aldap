package webapi

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
)

// TestStage38b_RefusedClient: a call to the web API without the right token
// is an event that names the application and the source, never the call; a
// flood of them makes one event for a source, a client and an answer in a
// minute.
func TestStage38b_RefusedClient(t *testing.T) {
	e := newEnv(t)
	calls := func() []string {
		all := e.ev.all()
		out := make([]string, 0, len(all))
		for _, ev := range all {
			if ev.Event != events.APICall || ev.Level != events.LevelMedium || ev.ClientIP != ev.Data["client_ip"] {
				t.Errorf("event %+v", ev)
			}
			out = append(out, fmt.Sprint(ev.Data["method"], " ", ev.Data["path"], " ", ev.Data["token_name"], " ", ev.ClientIP, " ", ev.Data["status"]))
		}
		return out
	}
	wrong := strings.Repeat("x", 40)
	for range 5 {
		e.do(req{method: "GET", path: adminPrefix + "users/alice.adams", token: wrong, source: "192.0.2.7:4000"})
		e.do(req{method: strings.Repeat("M", 40), path: portalPrefix + "login", source: "[2001:db8::1]:4000", token: wrong})
		e.do(req{method: "GET", path: portalPrefix + "login", source: "[2001:db8::2]:4000", token: wrong}) // the same /64
		e.do(req{method: "GET", path: adminPrefix + "users/alice.adams", token: portalToken})
		e.do(req{method: "GET", path: adminPrefix + "users/alice.adams", token: adminToken, source: "198.51.100.9:4000"})
	}
	got := calls()
	if len(got) != 4 {
		t.Fatalf("%d events, want 4: %q", len(got), got)
	}
	if want := fmt.Sprintf("GET %s  192.0.2.7 %d", adminPrefix, http.StatusUnauthorized); got[0] != want {
		t.Errorf("event %q, want %q", got[0], want)
	}
	if want := fmt.Sprintf("%s %s  2001:db8::1 %d", strings.Repeat("M", 16), portalPrefix, http.StatusUnauthorized); got[1] != want {
		t.Errorf("event %q, want %q", got[1], want)
	}
	if strings.Contains(strings.Join(got, " "), "alice") || strings.Contains(strings.Join(got, " "), wrong) {
		t.Errorf("the events name the call or the token: %q", got)
	}
	e.clk.add(refusalEvery)
	e.do(req{method: "GET", path: adminPrefix + "users", token: wrong, source: "192.0.2.7:4000"})
	if n := len(calls()); n != 5 {
		t.Errorf("%d events after a minute, want 5", n)
	}
	var f refusals
	now := time.Now()
	for i := range maxRefusals + 5 {
		f.first(fmt.Sprint(i), now)
	}
	if len(f.at) > maxRefusals {
		t.Errorf("the table of refusals grew to %d", len(f.at))
	}
}
