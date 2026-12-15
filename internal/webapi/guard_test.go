package webapi

import (
	"net/http"
	"strings"
	"testing"
)

// TestGuard_Bounds: the lock by hand, the protection mode and the
// learning refuse values out of bounds, before the daemon is asked, and
// nothing is audited.
func TestGuard_Bounds(t *testing.T) {
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p))
	l := e.sessionOf(dir.admins["k-alice"])
	for _, tc := range []struct {
		name, method, path string
		body               any
	}{
		{"unknown target", http.MethodPost, "locks", LockRequest{Target: "host", Key: "203.0.113.9"}},
		{"no target", http.MethodPost, "locks", LockRequest{Key: "203.0.113.9"}},
		{"zero duration", http.MethodPost, "locks", LockRequest{Target: TargetIP, Key: "203.0.113.9", Duration: "0s"}},
		{"negative duration", http.MethodPost, "locks", LockRequest{Target: TargetIP, Key: "203.0.113.9", Duration: "-1h"}},
		{"duration over a year", http.MethodPost, "locks", LockRequest{Target: TargetIP, Key: "203.0.113.9", Duration: "8761h"}},
		{"duration not a duration", http.MethodPost, "locks", LockRequest{Target: TargetIP, Key: "203.0.113.9", Duration: "tomorrow"}},
		{"reason too long", http.MethodPost, "locks", LockRequest{Target: TargetAccount, Key: "alice", Reason: strings.Repeat("x", maxReasonLen+1)}},
		{"unknown field", http.MethodPost, "locks", map[string]string{"target": TargetIP, "key": "203.0.113.9", "until": "2027-01-01"}},
		{"lockdown maybe", http.MethodPost, "lockdown", LockdownRequest{State: "maybe"}},
		{"lockdown empty", http.MethodPost, "lockdown", LockdownRequest{}},
		{"learning over 30 days", http.MethodPost, "baseline/learn", LearnRequest{Duration: "721h"}},
		{"learning zero", http.MethodPost, "baseline/learn", LearnRequest{Duration: "0s"}},
	} {
		p.reset()
		audited := 0
		for _, ev := range e.ev.all() {
			if ev.Event == "admin_action" {
				audited++
			}
		}
		r := e.as(l, tc.method, tc.path, tc.body)
		if r.status != http.StatusBadRequest || r.code() != "bad_request" {
			t.Errorf("%s: %d %s, want 400 bad_request", tc.name, r.status, r.body)
		}
		if got := p.noted(); len(got) != 0 {
			t.Errorf("%s: the daemon was asked: %v", tc.name, got)
		}
		after := 0
		for _, ev := range e.ev.all() {
			if ev.Event == "admin_action" {
				after++
			}
		}
		if after != audited {
			t.Errorf("%s: a refused action was audited", tc.name)
		}
	}

	// The defaults: 15 minutes for a lock, a day for the learning.
	p.reset()
	if r := e.as(l, http.MethodPost, "locks", LockRequest{Target: TargetIP, Key: "203.0.113.9"}); r.status != http.StatusCreated {
		t.Fatalf("a lock without a duration: %d %s", r.status, r.body)
	}
	if r := e.as(l, http.MethodPost, "baseline/learn", LearnRequest{}); r.status != http.StatusOK {
		t.Fatalf("learning without a duration: %d %s", r.status, r.body)
	}
	want := []string{`lock ip 203.0.113.9 15m0s ""`, "learn 24h0m0s"}
	if got := p.noted(); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("defaults: %v, want %v", got, want)
	}
}
