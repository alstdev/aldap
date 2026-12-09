//go:build integration

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
)

// stage21Office names test directory accounts by CN under OU=Office.
func stage21Office(cn string) string { return "CN=" + cn + ",OU=Office,DC=test,DC=aldap" }

// setUAC changes userAccountControl of test directory accounts: 514 is
// disabled, which the default AD filter drops from the selection.
func (r *running) setUAC(t *testing.T, uac string, cns ...string) {
	t.Helper()
	for _, cn := range cns {
		e := r.dc.Dir.Lookup(stage21Office(cn))
		if e == nil {
			t.Fatalf("no entry %s", cn)
		}
		e = e.Clone()
		e.Set("userAccountControl", uac)
		if err := r.dc.Dir.Upsert(e); err != nil {
			t.Fatal(err)
		}
	}
}

// replicaStatus returns the /v1/status replica line of a profile.
func replicaStatus(t *testing.T, ctl *controller, profile string) api.ReplicaStatus {
	t.Helper()
	for _, s := range ctl.Replicas() {
		if s.Profile == profile {
			return s
		}
	}
	t.Fatalf("no replica status for %s", profile)
	return api.ReplicaStatus{}
}

// TestStage21_CopyFromDisk is TESTING.md 63 (its own-password bind part
// is in Stage 22): in vault mode the copy is written to replica.db and a
// restart without the upstream serves it, with its age in /v1/status and
// in the metric.
func TestStage21_CopyFromDisk(t *testing.T) {
	t.Setenv("ALDAP_SERVER_MODE", "vault")
	k := newStoreKeys(t)
	r := startDaemonApp(t, k.fileTOML(), stage9Replica)
	synced := waitEvents(t, r, "first sync", events.ReplicaSynced, nil)
	n := synced.Data["entries"]
	if st := replicaStatus(t, r.controller(), "app"); !st.Synced || st.Source != "upstream" || float64(st.Entries) != n || st.Held {
		t.Fatalf("status before restart = %+v", st)
	}

	r.dc.Kill()
	r.d.stop()
	r.d.state.close()
	r2 := restart(t, r)
	ctl := r2.controller()
	st := replicaStatus(t, ctl, "app")
	if !st.Synced || st.Source != "disk" || float64(st.Entries) != n {
		t.Fatalf("status after restart = %+v", st)
	}
	c := r2.clientConn(t)
	if res := search(t, c, tUsersDN, aliceFilter, "mail"); len(res.Entries) != 1 || res.Entries[0].GetAttributeValue("mail") != "alice.adams@test.aldap" {
		t.Fatalf("search from the copy on disk: %v", res.Entries)
	}
	if res := search(t, c, tUsersDN, "(objectClass=*)"); float64(len(res.Entries)) != n {
		t.Fatalf("copy on disk: %d entries, want %v", len(res.Entries), n)
	}
	for _, sp := range r2.d.profiles {
		if sp.cache != nil {
			sp.cache.sweep(sp.name, r2.d.state.metrics)
		}
	}
	if body := scrape(t, r2.d.state.metrics); !strings.Contains(body, `aldap_replica_age_seconds{profile="app"}`) {
		t.Error("no replica age metric for the copy on disk")
	}
	// The forced sync fails with the upstream off; the copy stays.
	if err := ctl.Sync(context.Background(), "app"); err != nil {
		t.Fatal(err)
	}
	waitEvents(t, r2, "sync without upstream", events.ReplicaSyncFailed, nil)
	if st := replicaStatus(t, ctl, "app"); st.Source != "disk" || float64(st.Entries) != n {
		t.Fatalf("after the failed sync = %+v", st)
	}
}

// TestStage21_CopyProxyMode: without server.mode = vault the copy is not
// written, also with [store] (proxy mode stays as it was).
func TestStage21_CopyProxyMode(t *testing.T) {
	k := newStoreKeys(t)
	r := startDaemonApp(t, k.fileTOML(), stage9Replica)
	waitEvents(t, r, "first sync", events.ReplicaSynced, nil)
	r.dc.Kill()
	r.d.stop()
	r.d.state.close()
	r2 := restart(t, r)
	if st := replicaStatus(t, r2.controller(), "app"); st.Synced {
		t.Fatalf("proxy mode served a copy from disk: %+v", st)
	}
}

// TestStage21_Guard is TESTING.md 67 and 68 through the daemon: a sync
// that loses more than guard_percent is held (sync_held), the copy in
// force keeps serving; reject keeps it, a smaller loss is applied, approve
// applies the held snapshot. Every event is valid against the schema.
func TestStage21_Guard(t *testing.T) {
	t.Setenv("ALDAP_SERVER_MODE", "vault")
	k := newStoreKeys(t)
	r := startDaemonApp(t, k.fileTOML()+"\n[directory]\nguard_min_users = 5\n", stage9Replica)
	ctx := context.Background()
	ctl := r.controller()
	first := waitEvents(t, r, "first sync", events.ReplicaSynced, nil)
	before := int(first.Data["entries"].(float64))
	countSynced := func() int { return len(findEvents(r, events.ReplicaSynced, nil)) }
	entries := func() int {
		t.Helper()
		return len(search(t, r.clientConn(t), tUsersDN, "(objectClass=*)").Entries)
	}

	// 5 of the copy (over 20%): held.
	held := []string{"Dan Davis", "Eve Evans", "Frank Foster", "Grace Green", "Hank Hill"}
	r.setUAC(t, "514", held...)
	if err := ctl.Sync(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	ev := waitEvents(t, r, "held", events.SyncHeld, nil)
	if ev.Level != events.LevelHigh || ev.Profile != "app" || ev.Data["before"] != float64(before) || ev.Data["lost"] != float64(5) {
		t.Fatalf("sync_held = %+v", ev)
	}
	h, err := ctl.Held("app")
	if err != nil || h.Lost != 5 || h.Before != before || h.After != before-5 || len(h.Changes) != 5 || h.ID == "" {
		t.Fatalf("held = %+v, %v", h, err)
	}
	if got := entries(); got != before {
		t.Fatalf("the held snapshot is served: %d entries", got)
	}
	if st := replicaStatus(t, ctl, "app"); !st.Held {
		t.Fatalf("status = %+v", st)
	}

	// Reject: the copy stays, nothing is held.
	if _, err := ctl.DecideHeld("app", false, "", "admin"); err != nil {
		t.Fatal(err)
	}
	waitEvents(t, r, "reject", events.SyncRejected, nil)
	if _, err := ctl.Held("app"); !errors.Is(err, api.ErrNotHeld) {
		t.Fatalf("after reject: %v", err)
	}
	if got := entries(); got != before {
		t.Fatalf("after reject: %d entries", got)
	}

	// 2 of the copy (about 10%): applied.
	r.setUAC(t, "512", held...)
	r.setUAC(t, "514", "Ivy Irwin", "Kate King")
	n := countSynced()
	if err := ctl.Sync(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return countSynced() > n })
	if got := entries(); got != before-2 {
		t.Fatalf("small loss not applied: %d entries, want %d", got, before-2)
	}

	// Held again, then approved with the reviewed ID.
	r.setUAC(t, "514", held...)
	if err := ctl.Sync(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(findEvents(r, events.SyncHeld, nil)) > 1 })
	h, err = ctl.Held("app")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.DecideHeld("app", true, "not-the-reviewed-one", "admin"); !errors.Is(err, api.ErrHeldChanged) {
		t.Fatalf("approve of another snapshot: %v", err)
	}
	if got, err := ctl.DecideHeld("app", true, h.ID, "admin"); err != nil || got.ID != h.ID || got.Lost != 5 {
		t.Fatalf("approve = %+v, %v", got, err)
	}
	ok := waitEvents(t, r, "approve", events.SyncApproved, nil)
	if ok.Data["by"] != "admin" || ok.Data["lost"] != float64(5) {
		t.Fatalf("sync_approved = %+v", ok)
	}
	if got := entries(); got != before-7 {
		t.Fatalf("approved snapshot: %d entries, want %d", got, before-7)
	}
	if _, err := ctl.DecideHeld("app", true, "", "admin"); !errors.Is(err, api.ErrNotHeld) {
		t.Fatalf("second approve: %v", err)
	}
	schematest.Check(t, eventsOf(r)...)
}

// TestStage21_AdminSelection: the members of the [web.admin] role groups
// (nested ones included) are kept in the store, the highest role wins; a
// configuration without role groups empties the stored selection.
func TestStage21_AdminSelection(t *testing.T) {
	t.Setenv("ALDAP_SERVER_MODE", "vault")
	k := newStoreKeys(t)
	admin := "\n[web.admin]\nadmin_group = \"CN=Directors,CN=Users,DC=test,DC=aldap\"\noperator_group = \"CN=Managers,CN=Users,DC=test,DC=aldap\"\n"
	r := startDaemon(t, k.fileTOML()+admin)
	ctl := r.controller()
	waitFor(t, func() bool { return ctl.StoreStatus().Admins == 6 })
	admins, err := dirstate.LoadAdmins(r.d.state.vault.st)
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]string{}
	for _, a := range admins {
		roles[a.Account.SAM] = a.Role
		if len(a.Account.GUID) != 16 {
			t.Errorf("%s: no objectGUID", a.Account.SAM)
		}
	}
	want := map[string]string{"alice.adams": "admin", "frank.foster": "admin", "bob.brown": "operator", "dan.davis": "operator", "hank.hill": "operator", "olga.owens": "operator"}
	for sam, role := range want {
		if roles[sam] != role {
			t.Errorf("%s: role %q, want %q (all: %v)", sam, roles[sam], role, roles)
		}
	}

	// Without role groups the selection is emptied.
	r.d.stop()
	r.d.state.close()
	b, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.path, []byte(strings.Replace(string(b), admin, "\n", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := restart(t, r)
	waitFor(t, func() bool { return r2.controller().StoreStatus().Admins == 0 })
}
