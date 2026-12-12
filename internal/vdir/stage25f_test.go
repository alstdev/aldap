package vdir

// Stage 25f: the decisions of the owner on the findings of the Stage 25e
// audit (docs/DECISIONS.md, rows of 2026-12-12).

import (
	"context"
	"errors"
	"testing"

	"aldap/internal/config"
	"aldap/internal/events"
)

// TestStage25f_ReplicaSync_TruncatedProxy: without the access state
// (server.mode = "proxy") a replica sync whose user search the directory
// cut at its size limit fails as in the vault mode (SPEC §5.1, finding
// E-17, scenario 151). Before Stage 25f the cut result became the copy of
// the proxy mode.
func TestStage25f_ReplicaSync_TruncatedProxy(t *testing.T) {
	f := newFixture(t, func(p *config.Profile) { p.Filter = allUsers })
	if f.d.o.Access != nil {
		t.Fatal("the fixture of the proxy mode has the access state")
	}
	_, n, err := f.d.SyncReplica(context.Background())
	if err != nil || n < 5 {
		t.Fatalf("complete sync: %d accounts, err=%v", n, err)
	}
	f.d.up = cutSearcher{Searcher: f.d.up, keep: 3}
	if _, n, err := f.d.SyncReplica(context.Background()); !errors.Is(err, errTruncated) {
		t.Fatalf("proxy mode: a sync cut at the size limit of the directory gave %d accounts, err=%v; want errTruncated", n, err)
	}
}

// TestStage25f_ReplicaSync_TruncatedMembershipProxy: the same for a member
// search of the group membership of a replica in the proxy mode.
func TestStage25f_ReplicaSync_TruncatedMembershipProxy(t *testing.T) {
	f := newFixture(t, func(p *config.Profile) {
		p.Filter = allUsers
		p.Groups = map[string]config.Group{"staff": {ObjectClass: "groupOfNames", Members: config.GroupMembers{ADGroups: []string{staffGroup}}}}
	})
	f.resync(t)
	if f.d.o.Access != nil {
		t.Fatal("the fixture of the proxy mode has the access state")
	}
	f.d.src = cutSource{SearchSource: f.d.src, keep: 3}
	if _, _, err := f.d.SyncReplica(context.Background()); !errors.Is(err, errTruncated) {
		t.Fatalf("proxy mode: a member search cut at the size limit of the directory gave err=%v; want errTruncated", err)
	}
}

// TestStage25f_ReplicaSync_CutKeepsCopy: scenario 151 with the replica of
// the proxy mode: a cut sync keeps the copy in force and reports
// replica_sync_failed{upstream_error}; the next complete sync replaces it.
func TestStage25f_ReplicaSync_CutKeepsCopy(t *testing.T) {
	f, rep := replicaFixture(t, func(p *config.Profile) { p.Filter = allUsers })
	if err := rep.Sync(context.Background(), f.d.SyncReplica); err != nil {
		t.Fatal(err)
	}
	snap := rep.Snapshot()
	if snap == nil || snap.Entries < 5 {
		t.Fatalf("first sync: %+v", snap)
	}
	full := f.d.up
	f.d.up = cutSearcher{Searcher: full, keep: 3}
	if err := rep.Sync(context.Background(), f.d.SyncReplica); !errors.Is(err, errTruncated) {
		t.Fatalf("cut sync: err=%v, want errTruncated", err)
	}
	if got := rep.Snapshot(); got != snap {
		t.Fatalf("a cut sync replaced the copy: %d entries, was %d", got.Entries, snap.Entries)
	}
	ev := f.ev.last(events.ReplicaSyncFailed)
	if ev == nil || ev.Reason != "upstream_error" {
		t.Fatalf("replica_sync_failed: %+v", ev)
	}
	f.d.up = full
	if err := rep.Sync(context.Background(), f.d.SyncReplica); err != nil {
		t.Fatal(err)
	}
	if got := rep.Snapshot(); got == snap || got.Entries != snap.Entries {
		t.Fatalf("a complete sync after the cut one: %+v", got)
	}
	f.ev.check(t)
}
