//go:build integration

package main

// Stage 25e audit: regression tests of the findings over a running daemon
// in vault mode that need the integration helpers (docs/AUDIT.md,
// «Stage 25e»).

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/keyholder/khtest"
)

// TestAudit25e_StoreLockedStart_GuardsAgainstDiskCopy: after a start with
// the store locked (Keyholder refused or down) the copy on disk is not
// read yet, so the first sync from the directory has nothing to be
// compared with. Once the store opens, the guard compares the copy in
// force with the copy on disk before it replaces it (finding E-19): a
// directory that lost more than guard_percent of the accounts is held,
// and the copy from disk serves. Before the fix the first sync was applied
// unguarded and overwrote the copy on disk at the unlock.
func TestAudit25e_StoreLockedStart_GuardsAgainstDiskCopy(t *testing.T) {
	vaultMode(t)
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	guard := "\n[directory]\nguard_min_users = 5\n"
	r := startDaemonApp(t, k.fileTOML()+guard, stage9Replica)
	first := waitEvents(t, r, "first sync", events.ReplicaSynced, nil)
	before := int(first.Data["entries"].(float64))
	r.d.stop()
	r.d.state.close()

	// 5 accounts of the copy (over 20%) leave the selection.
	lost := []string{"Dan Davis", "Eve Evans", "Frank Foster", "Grace Green", "Hank Hill"}
	r.setUAC(t, "514", lost...)

	// Restart with the second half in a Keyholder that refuses.
	b, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := strings.Replace(string(b), k.fileTOML(), k.keyholderTOML(srv, "2s"), 1)
	if cfg == string(b) {
		t.Fatal("store section not found in the configuration")
	}
	if err := os.WriteFile(r.path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.SetMode(khtest.Refuse)
	r2 := restart(t, r)
	ctl := r2.controller()
	waitFor(t, func() bool { return ctl.StoreStatus().Reason == "keyholder_refused" })
	syncs := func() int {
		return len(findEvents(r2, events.ReplicaSynced, nil)) + len(findEvents(r2, events.SyncHeld, nil))
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && syncs() == 0; {
		time.Sleep(50 * time.Millisecond)
	}
	locked := replicaStatus(t, ctl, "app")

	// Open the store; whatever sync runs next must be compared with the
	// copy that was on disk.
	srv.SetMode(khtest.Release)
	if _, err := ctl.StoreUnlock(context.Background()); err != nil {
		t.Fatal(err)
	}
	var st api.ReplicaStatus
	var h api.HeldSnapshot
	var herr error
	for end := time.Now().Add(10 * time.Second); ; {
		st = replicaStatus(t, ctl, "app")
		h, herr = ctl.Held("app")
		if st.Entries == before && herr == nil && h.Lost == len(lost) {
			return
		}
		if time.Now().After(end) {
			break
		}
		_ = ctl.Sync(context.Background(), "app")
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("a start with the store locked bypassed the guard: the copy on disk had %d accounts; while locked the copy in force had %d (source %s, held=%v); after the unlock %d accounts, held: %+v err=%v",
		before, locked.Entries, locked.Source, locked.Held, st.Entries, h, herr)
}
