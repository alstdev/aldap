//go:build integration

package main

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/ids"
	"aldap/internal/ratelimit"
	"aldap/internal/webapi"
)

// sessionAlerts are the alerts of the console for one session and the raw
// answer.
func (p *panelRun) sessionAlerts(t *testing.T, l webapi.Login) (map[string]api.Alert, string) {
	t.Helper()
	var info webapi.SessionInfo
	status, raw := p.do(t, http.MethodGet, "session", l, nil, &info)
	want(t, "session", status, raw, http.StatusOK, "")
	out := map[string]api.Alert{}
	for _, a := range info.Alerts {
		out[a.Cause] = a
	}
	return out, raw
}

// TestStage38b_Alerts covers TESTING.md 446: each cause raises its alert
// and ends it, the roles below admin see the cause and the time only, the
// role admin sees what it is about, and GET /v1/status gives the same.
func TestStage38b_Alerts(t *testing.T) {
	copies := filepath.Join(t.TempDir(), "copies")
	free := &volumes{free: map[string]float64{}, ids: map[string]uint64{}, hang: map[string]chan struct{}{}}
	l := startLevels(t, "vault", "[store.backup]\ndir = \""+copies+"\"\n[directory]\nguard_min_users = 5\n", "")
	viewer := l.signedIn(t, "grace.green", config.RoleViewer)
	d, v := l.r.d, l.r.d.state.vault
	storeDir := d.cfg.Store.Dir
	d.state.disks.free = free.read
	bindFrom := func(n int) {
		for i := range n {
			d.state.ids.Bind(ids.BindObs{Profile: "app", IP: "203.0.113.9", Account: "person" + string(rune('a'+i)), PwHash: "same", Reason: "invalid_credentials"})
		}
	}
	causes := []struct {
		cause      string
		start, end func()
		object     string
	}{
		{api.AlertLockdown, func() { d.state.limiter.SetLockdown(true, ratelimit.SourceAPI) }, func() { d.state.limiter.SetLockdown(false, ratelimit.SourceAPI) }, ""},
		{api.AlertBackup, func() { v.backupFailed(v.bk, "write", errors.New("no space")) }, func() { v.bk.mu.Lock(); v.bk.failed, v.bk.last = "", v.bk.now(); v.bk.mu.Unlock() }, ""},
		{api.AlertDisk, func() {
			free.set(storeDir, 7, 4)
			d.state.disks.check(context.Background(), []watchedDir{{volumeStore, storeDir}}, 10)
		},
			func() {
				free.set(storeDir, 7, 44)
				d.state.disks.check(context.Background(), []watchedDir{{volumeStore, storeDir}}, 10)
			}, volumeStore},
		{api.AlertAttack, func() { bindFrom(20) }, nil, ids.KindSpray},
		{api.AlertHeld, func() {
			l.r.setUAC(t, "514", "Dan Davis", "Eve Evans", "Frank Foster", "Hank Hill", "Ivy Irwin")
			if err := l.ctl.Sync(context.Background(), "app"); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { _, err := l.ctl.Held("app"); return err == nil })
		}, func() {
			if _, err := l.ctl.DecideHeld("app", false, "", "admin"); err != nil {
				t.Fatal(err)
			}
		}, "app"},
		{api.AlertDirectory, func() {
			l.r.dc.Stop()
			waitUpTo(t, directoryBack, func() bool { return len(d.directoryAlerts()) > 0 })
		}, nil, "ad"},
	}
	for _, c := range causes {
		if have, _ := l.sessionAlerts(t, l.em); have[c.cause].Cause != "" {
			t.Fatalf("%s: the alert holds before its cause", c.cause)
		}
		c.start()
		have, _ := l.sessionAlerts(t, l.em)
		if a := have[c.cause]; a.Cause == "" || a.Since.IsZero() || a.Object != c.object {
			t.Errorf("%s: the role admin sees %+v", c.cause, a)
		}
		seen, raw := l.sessionAlerts(t, viewer)
		a := seen[c.cause]
		if a.Cause == "" || !a.Since.Equal(have[c.cause].Since) {
			t.Errorf("%s: the role viewer sees %+v", c.cause, a)
		}
		if a.Object != "" || a.Reason != "" || a.Accounts != 0 || a.Addresses != 0 || a.FreePercent != nil || strings.Contains(raw, "object") {
			t.Errorf("%s: the role viewer sees the details: %s", c.cause, raw)
		}
		var st struct{ Alerts []api.Alert }
		status, raw := ipcCall(t, l.sock, http.MethodGet, "/v1/status", nil, &st)
		want(t, "status", status, raw, http.StatusOK, "")
		if !slices.ContainsFunc(st.Alerts, func(x api.Alert) bool { return x.Cause == c.cause && x.Object == c.object }) {
			t.Errorf("%s: GET /v1/status has %+v", c.cause, st.Alerts)
		}
		if c.end == nil {
			continue
		}
		c.end()
		for _, s := range []webapi.Login{l.em, viewer} {
			if have, _ := l.sessionAlerts(t, s); have[c.cause].Cause != "" {
				t.Errorf("%s: the role %s sees the alert after its cause is gone", c.cause, s.Role)
			}
		}
	}
}
