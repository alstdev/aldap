package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/webapi"
)

// TestStage31e_ConsoleGuard: the lock by hand, the protection mode, the
// suspicious addresses and accounts, the update of a directory copy and
// the learning of the baseline of the console reach the limiter, the
// detectors and the copy of the running core, as the CLI does (SPEC
// §29.9).
func TestStage31e_ConsoleGuard(t *testing.T) {
	p := startPanel(t, "proxy", "")
	em := p.rescue(t)
	const user, pass = "alice.adams@test.aldap", "alice.adams-pass"
	if err := p.r.userBind(t, user, pass); err != nil {
		t.Fatalf("bind before the lock: %v", err)
	}

	// A lock by hand: any form of the name reaches the lock the sign-ins
	// count, until the lock is removed.
	var l webapi.Lock
	status, body := p.do(t, http.MethodPost, "locks", em, webapi.LockRequest{Target: "account", Key: `TEST\Alice.Adams`, Duration: "1h", Reason: "ticket 7"}, &l)
	want(t, "lock by hand", status, body, http.StatusCreated, "")
	if l.Key != "alice.adams" || l.Source != "panel" || l.Reason != "ticket 7" || l.Until.Before(time.Now().Add(59*time.Minute)) || l.Until.After(time.Now().Add(61*time.Minute)) {
		t.Fatalf("the lock: %+v", l)
	}
	if err := p.r.userBind(t, user, pass); err == nil {
		t.Fatal("a locked account signed in")
	}
	waitFor(t, func() bool { return len(p.events(events.BindBlocked, nil)) > 0 })
	var locks []webapi.Lock
	status, body = p.do(t, http.MethodGet, "locks", em, nil, &locks)
	want(t, "locks", status, body, http.StatusOK, "")
	if !slices.ContainsFunc(locks, func(x webapi.Lock) bool {
		return x.Target == "account" && x.Key == "alice.adams" && x.Reason == "ticket 7"
	}) {
		t.Fatalf("the admin panel does not list the lock: %+v", locks)
	}
	status, body = p.do(t, http.MethodDelete, "locks/account/alice.adams", em, nil, nil)
	want(t, "unlock", status, body, http.StatusNoContent, "")
	if err := p.r.userBind(t, user, pass); err != nil {
		t.Fatalf("bind after the unlock: %v", err)
	}

	// Values the core refuses: nothing is locked.
	for name, req := range map[string]webapi.LockRequest{
		"an address that is not one": {Target: "ip", Key: "not-an-address"},
		"an empty account":           {Target: "account", Key: " "},
		"a year and an hour":         {Target: "ip", Key: "192.0.2.10", Duration: "8761h"},
	} {
		status, body = p.do(t, http.MethodPost, "locks", em, req, nil)
		want(t, name, status, body, http.StatusBadRequest, "bad_request")
	}
	if n := len(p.ctl.daemon().state.limiter.Locks()); n != 0 {
		t.Fatalf("%d locks after refused values", n)
	}

	// The protection mode: on, the sign-in is refused; off, it works again.
	var g webapi.Guard
	status, body = p.do(t, http.MethodPost, "lockdown", em, webapi.LockdownRequest{State: "on"}, nil)
	want(t, "protection mode on", status, body, http.StatusNoContent, "")
	status, body = p.do(t, http.MethodGet, "guard", em, nil, &g)
	want(t, "guard", status, body, http.StatusOK, "")
	if !g.Lockdown || g.Source != "panel" || !g.Anomaly {
		t.Fatalf("guard while on: %+v", g)
	}
	if err := p.r.userBind(t, user, pass); err == nil {
		t.Fatal("a sign-in was served in protection mode")
	}
	status, body = p.do(t, http.MethodPost, "lockdown", em, webapi.LockdownRequest{State: "off"}, nil)
	want(t, "protection mode off", status, body, http.StatusNoContent, "")
	if err := p.r.userBind(t, user, pass); err != nil {
		t.Fatalf("bind after the protection mode: %v", err)
	}

	// Failed sign-ins make an account suspicious.
	for range 2 {
		_ = p.r.userBind(t, user, "wrong-password")
	}
	waitFor(t, func() bool {
		var list []webapi.Indicator
		status, _ := p.do(t, http.MethodGet, "indicators", em, nil, &list)
		return status == http.StatusOK && slices.ContainsFunc(list, func(in webapi.Indicator) bool {
			return in.Target == "account" && in.Key == "alice.adams" && in.Score > 0 && slices.Contains(in.Reasons, "bind_fail") && !in.Locked
		})
	})

	// The learning of the baseline: the whole process learns again.
	var learning webapi.Learning
	status, body = p.do(t, http.MethodPost, "baseline/learn", em, webapi.LearnRequest{Duration: "2h"}, &learning)
	want(t, "learn", status, body, http.StatusOK, "")
	if d := time.Until(learning.Until); d < 119*time.Minute || d > 121*time.Minute {
		t.Fatalf("learning until %s", learning.Until)
	}
	if until, ok := p.ctl.daemon().state.ids.LearningUntil(); !ok || !until.Equal(learning.Until) {
		t.Fatalf("the detectors learn until %s (%v), the answer says %s", until, ok, learning.Until)
	}
	status, body = p.do(t, http.MethodGet, "guard", em, nil, &g)
	want(t, "guard while learning", status, body, http.StatusOK, "")
	if g.LearningUntil == nil || !g.LearningUntil.Equal(learning.Until) {
		t.Fatalf("guard while learning: %+v", g)
	}

	// The update of a copy: one more sync; an application without a copy
	// and an unknown one are refused.
	synced := func() int {
		return len(p.events(events.ReplicaSynced, func(e events.Record) bool { return strings.Contains(e.Profile, "app") }))
	}
	before := synced()
	status, body = p.do(t, http.MethodPost, "apps/app/sync", em, nil, nil)
	want(t, "sync now", status, body, http.StatusNoContent, "")
	waitFor(t, func() bool { return synced() > before })
	status, body = p.do(t, http.MethodPost, "apps/nowhere/sync", em, nil, nil)
	want(t, "sync of an unknown application", status, body, http.StatusNotFound, "not_found")

	acts := p.actions()
	for _, line := range []string{"lock account:alice.adams rescue admin", "unlock account:alice.adams rescue admin", "lockdown_on  rescue admin",
		"lockdown_off  rescue admin", "baseline_learn 2h0m0s rescue admin", "sync_start app rescue admin"} {
		if !slices.Contains(acts, line) {
			t.Errorf("admin actions lack %q: %v", line, acts)
		}
	}
	// The refused calls were not audited.
	if n := len(acts); n != 6 {
		t.Errorf("%d admin actions, want 6: %v", n, acts)
	}
}
