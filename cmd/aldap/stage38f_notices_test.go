package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/privacy"
)

// TestStage38f_EveryTermIsTold: two people send a request on one day and two
// breaches are found together. A channel with the default events and the
// default cooldown tells of each and reminds of each term, and the console
// shows an alert until they are closed.
func TestStage38f_EveryTermIsTold(t *testing.T) {
	kinds := []string{"data_request_created", "data_request_reminder", "breach_created", "breach_reminder"}
	var mu sync.Mutex
	got := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		for _, k := range kinds {
			if strings.Contains(string(b), k) {
				got[k]++
			}
		}
	}))
	defer srv.Close()
	r, clk, _ := privacyAppWith(t, fmt.Sprintf("\n[[notify.channel]]\nname = \"admins\"\ntype = \"webhook\"\nurl = %q\n", srv.URL), "ann", "bea")
	r.syncCopy(t)
	c, v := r.controller(), r.d.state.vault
	terms := func() []api.Alert {
		var out []api.Alert
		for _, a := range r.d.alerts() {
			if a.Cause == api.AlertTerms {
				out = append(out, a)
			}
		}
		return out
	}
	if a := terms(); len(a) != 0 {
		t.Fatalf("alerts without a request: %+v", a)
	}
	requests, breaches := make([]string, 0, 2), make([]string, 0, 2)
	for _, name := range []string{"ann", "bea"} {
		q, err := c.RegisterRequest(logCtx(), api.DataRequestNew{Account: name, Type: privacy.ReqErase, Note: "A letter.", Comment: "Please."}, "keeper")
		if err != nil {
			t.Fatal(err)
		}
		requests = append(requests, q.ID)
	}
	found := v.now().Truncate(time.Minute)
	for range 2 {
		b, err := c.CreateBreach(logCtx(), privacy.BreachFacts{What: "A lost laptop.", Found: found, Data: "Names.", Whose: "Staff.", People: 3}, "keeper")
		if err != nil {
			t.Fatal(err)
		}
		breaches = append(breaches, b.ID)
	}
	// The hourly checks of eight days: past the terms of the breaches and
	// the reminder of the requests.
	for range 8 * 24 {
		clk.add(time.Hour)
		v.remindRequests()
	}
	a := terms()
	if len(a) != 2 || a[0].Reason != api.TermsRequests || a[0].Accounts != 2 || a[1].Reason != api.TermsBreaches || a[1].Accounts != 2 ||
		a[1].Object != found.Add(privacy.BreachCountdown).UTC().Format(time.RFC3339) || len(a[0].Object) != len(privacy.DateLayout) {
		t.Errorf("alerts: %+v", a)
	}
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, k := range kinds {
			if got[k] < 2 {
				return false
			}
		}
		return true
	})
	for i := range requests {
		if _, err := c.CloseRequest(logCtx(), requests[i], api.DataRequestClose{Outcome: privacy.OutcomeRefused, Answer: "No."}, "keeper"); err != nil {
			t.Fatal(err)
		}
		if _, err := v.section().CloseBreach(breaches[i], "Done.", "keeper"); err != nil {
			t.Fatal(err)
		}
	}
	if a := terms(); len(a) != 0 {
		t.Errorf("alerts after everything is closed: %+v", a)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, k := range kinds {
		if got[k] != 2 {
			t.Errorf("%s: %d messages, want 2", k, got[k])
		}
	}
}
