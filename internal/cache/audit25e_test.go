package cache

// Stage 25e audit: regression tests of the findings in the replica
// (docs/AUDIT.md, «Stage 25e»).

import (
	"context"
	"testing"

	"aldap/internal/events"
)

// TestAudit25e_Recheck_GuardsCopyAppliedBeforeDisk: a copy applied before
// the copy on disk could be read is compared with it once it can be, as a
// sync is compared with the copy in force (finding E-19): a loss over the
// guard puts the copy from disk in force and holds the other for review
// (sync_held); a loss within it changes nothing; a replica without a copy
// has nothing to compare.
func TestAudit25e_Recheck_GuardsCopyAppliedBeforeDisk(t *testing.T) {
	clk, ev := newClock(), &evSink{}
	var applied []*Snapshot
	r := guarded(clk, ev, &applied)
	full := names("u", 40)
	disk := Snapshot{Data: full, Entries: len(full), At: clk.now()}
	if r.Recheck(disk) {
		t.Fatal("held without a copy")
	}
	// The first sync while the copy on disk is not readable: no copy, so
	// it is applied unguarded.
	if err := r.Sync(context.Background(), syncOf(full[10:])); err != nil {
		t.Fatal(err)
	}
	if !r.Recheck(disk) {
		t.Fatal("a copy that lost 25% of the copy on disk was not held")
	}
	if s := r.Snapshot(); s.Source != SourceDisk || s.Entries != 40 {
		t.Fatalf("copy in force = %s %d, want the copy from disk", s.Source, s.Entries)
	}
	h, ok := r.HeldSnapshot()
	if !ok || h.Diff.Lost != 10 || h.Diff.Before != 40 || h.Snap.Entries != 30 {
		t.Fatalf("held = %+v %v", h, ok)
	}
	if e := ev.last(); e.Event != events.SyncHeld || e.Data["lost"] != 10 {
		t.Fatalf("event = %+v", e)
	}

	// Within the guard nothing changes.
	r2 := guarded(clk, ev, &applied)
	if err := r2.Sync(context.Background(), syncOf(full[6:])); err != nil {
		t.Fatal(err)
	}
	if r2.Recheck(disk) {
		t.Fatal("a loss of 15% was held")
	}
	if s := r2.Snapshot(); s.Source != SourceUpstream || s.Entries != 34 {
		t.Fatalf("copy in force = %s %d", s.Source, s.Entries)
	}
}
