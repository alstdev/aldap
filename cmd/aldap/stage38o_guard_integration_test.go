//go:build integration

package main

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/events"
)

// TestStage38o_CopyLoss is TESTING.md 682 for the guard (SPEC §17.3): a copy
// for other settings is not served, so the first one for the new settings is
// applied whatever it lacks, and a large loss is an alert with the number. It
// ends with the people back or after a day. People without access before are
// no loss.
func TestStage38o_CopyLoss(t *testing.T) {
	vaultMode(t)
	clk := inactiveEnv(t, false)
	k := newStoreKeys(t)
	r := startDaemonApp(t, k.fileTOML()+"\n[directory]\nguard_min_users = 5\n", stage9Replica)
	waitEvents(t, r, "first sync", events.ReplicaSynced, nil)
	if told := r.recordAlerts(); len(told) != 0 {
		t.Fatalf("alerts with the first copy ever: %+v", told)
	}
	// next starts the core again with other settings of the application.
	n := 0
	next := func(change func()) {
		t.Helper()
		r.syncCopy(t)
		r.d.stop()
		r.d.state.close()
		change()
		b, err := os.ReadFile(r.path)
		if err != nil {
			t.Fatal(err)
		}
		n++
		if err := os.WriteFile(r.path, []byte(strings.Replace(string(b), `sync_interval = "`+strconv.Itoa(n)+`h"`, `sync_interval = "`+strconv.Itoa(n+1)+`h"`, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		r = restart(t, r)
		waitFor(t, func() bool { return copySynced(r.controller(), "app") })
		r.syncCopy(t)
	}
	gone := []string{"Dan Davis", "Eve Evans", "Frank Foster", "Grace Green", "Hank Hill"}
	r.setUAC(t, "514", gone...)
	if err := r.controller().Sync(context.Background(), "app"); err != nil {
		t.Fatal(err)
	}
	waitEvents(t, r, "held", events.SyncHeld, nil)
	if _, err := r.controller().DecideHeld("app", true, "", "admin"); err != nil {
		t.Fatal(err)
	}
	next(func() {
		for _, cn := range gone {
			r.remove(t, stage21Office(cn))
		}
	})
	if told := r.recordAlerts(); len(told) != 0 {
		t.Errorf("people who had no access are gone: %+v", told)
	}

	lost := []string{"Ivy Irwin", "Kate King", "Alice Adams", "Bob Brown"}
	next(func() { r.setUAC(t, "514", lost...) })
	if held := findEvents(r, events.SyncHeld, nil); len(held) != 0 {
		t.Errorf("the first copy for the new settings is held: %+v", held)
	}
	if err := r.userBind(t, "bob.brown", "bob.brown-pass"); err == nil {
		t.Error("a disabled person signs in: the copy is not applied")
	}
	told := r.recordAlerts()
	if len(told) != 1 || told[0].Reason != api.RecordsCopyLoss || told[0].Object != "app" || told[0].Accounts != len(lost) || !told[0].Since.Equal(clk.now()) {
		t.Fatalf("alerts: %+v", told)
	}
	if !strings.Contains(r.logs.String(), `"lost":4`) {
		t.Error("the log does not say how many")
	}
	// One is back: 3 people are still too many, and the alert goes on.
	r.setUAC(t, "512", lost[0])
	r.syncCopy(t)
	if again := r.recordAlerts(); len(again) != 1 || again[0].Accounts != len(lost)-1 || !again[0].Since.Equal(told[0].Since) {
		t.Errorf("one is back: %+v", again)
	}
	clk.add(lossShown)
	if told := r.recordAlerts(); len(told) != 0 {
		t.Errorf("a day later: %+v", told)
	}
	clk.add(-lossShown)
	r.setUAC(t, "512", lost...)
	r.syncCopy(t)
	if told := r.recordAlerts(); len(told) != 0 {
		t.Errorf("everybody is back: %+v", told)
	}
}

// TestStage38o_RebuiltDirectory is TESTING.md 682: the server of the directory
// is built again, and every entry has another identifier. The copy of it is
// held. With other settings it is applied with an alert, and then whoever had
// 2FA or a password of Insigno waits for a decision instead of signing in with
// the password of the directory alone; the others sign in.
func TestStage38o_RebuiltDirectory(t *testing.T) {
	for _, kind := range bothKinds {
		t.Run(kind, func(t *testing.T) {
			t.Setenv("ALDAP_DIRECTORY_GUARD_MIN_USERS", "5")
			p := startNamed(t, "vault", kind, false)
			p.enrolled(t, "bob.brown")
			p.r.setOwnPassword(t, "bob.brown", "Own-Password-Of-Bob-7")
			r := p.r
			for _, e := range r.dc.Dir.FindByAttr("objectClass", "user") {
				n := e.Clone()
				identify(n, "rebuilt "+e.DN)
				r.upsert(t, n)
			}
			if err := r.controller().Sync(t.Context(), "app"); err != nil {
				t.Fatal(err)
			}
			held := waitEvents(t, r, "held", events.SyncHeld, nil)
			if held.Data["lost"] != held.Data["before"] {
				t.Errorf("sync_held: %+v", held.Data)
			}
			r.dc.ResetCalls()
			for name, pw := range map[string]string{"bob.brown": bobPass, "dan.davis": "dan.davis-pass"} {
				if err := r.userBind(t, name, pw); err == nil {
					t.Errorf("%s signs in by a copy of entries the directory has no more", name)
				}
			}
			r.wentTo(t, false, "")

			r.stopDaemon()
			r.rewrite(t, func(s string) string {
				return strings.Replace(s, `cache.sync_interval = "1h"`, `cache.sync_interval = "2h"`, 1)
			})
			r = restart(t, r)
			waitFor(t, func() bool { return copySynced(r.controller(), "app") })
			var loss bool
			for _, a := range r.recordAlerts() {
				loss = loss || a.Reason == api.RecordsCopyLoss && a.Object == "app" && float64(a.Accounts) == held.Data["lost"]
			}
			if !loss {
				t.Errorf("alerts: %+v", r.recordAlerts())
			}
			if list := r.d.state.vault.names.holds.List(); len(list) != 1 || list[0].Key != r.keyOf(t, kind, bobDN) {
				t.Errorf("who waits: %+v", list)
			}
			if err := r.userBind(t, "bob.brown", bobPass); err == nil {
				t.Error("somebody with 2FA signs in without it")
			}
			if err := r.userBind(t, "dan.davis", "dan.davis-pass"); err != nil {
				t.Errorf("somebody without records: %v", err)
			}
		})
	}
}
