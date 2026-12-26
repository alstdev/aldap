package cache

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
)

// copyOf is test data: a list of account names. The guard compares them
// as accounts.
type copyOf []string

func asAccounts(v any) []dirstate.Account {
	c, _ := v.(copyOf)
	out := make([]dirstate.Account, len(c))
	for i, n := range c {
		out[i] = dirstate.Account{GUID: n, DN: "cn=" + n, SAM: n}
	}
	return out
}

func names(prefix string, n int) copyOf {
	out := make(copyOf, n)
	for i := range out {
		out[i] = prefix + string(rune('A'+i/26)) + string(rune('a'+i%26))
	}
	return out
}

func guarded(clk *clock, ev events.Sink, applied *[]*Snapshot) *Replica {
	g := dirstate.Guard{Percent: 20, MinUsers: 20}
	return NewReplica(ReplicaOptions{Profile: "app", Upstream: "ad", Interval: time.Minute, Events: ev, Logger: slog.New(slog.DiscardHandler), Now: clk.now,
		Guard: func(cur, next any) (dirstate.Diff, bool) {
			d := dirstate.Compare(asAccounts(cur), asAccounts(next), clk.now(), false)
			return d, g.Holds(d)
		},
		OnApply: func(s *Snapshot) { *applied = append(*applied, s) }})
}

func syncOf(c copyOf) SyncFunc {
	return func(context.Context) (any, int, error) { return c, len(c), nil }
}

// TestReplica_Guard covers TESTING 67 and 68: a sync losing 25% is held
// (the copy stays, sync_held), one losing 15% is applied; approval
// applies the held snapshot, rejection keeps the copy; the first sync is
// not limited.
func TestReplica_Guard(t *testing.T) {
	clk, ev := newClock(), &evSink{}
	var applied []*Snapshot
	r := guarded(clk, ev, &applied)
	ctx := context.Background()
	full := names("u", 40)
	if err := r.Sync(ctx, syncOf(full[:2])); err != nil { // first sync: no copy yet
		t.Fatal(err)
	}
	if err := r.Sync(ctx, syncOf(full)); err != nil {
		t.Fatal(err)
	}
	if len(applied) != 2 {
		t.Fatalf("applied %d copies, want 2", len(applied))
	}
	// 25% lost: held.
	clk.add(time.Minute)
	if err := r.Sync(ctx, syncOf(full[10:])); err != nil {
		t.Fatal(err)
	}
	if data, _, _ := r.Current(); len(data.(copyOf)) != 40 {
		t.Fatal("held snapshot replaced the copy")
	}
	h, ok := r.HeldSnapshot()
	if !ok || h.Diff.Lost != 10 || h.Diff.Percent != 25 || h.Snap.Entries != 30 || len(applied) != 2 {
		t.Fatalf("held = %+v %v, applied %d", h, ok, len(applied))
	}
	if e := ev.last(); e.Event != events.SyncHeld || e.Level != events.LevelHigh || e.Data["lost"] != 10 || e.Data["before"] != 40 || e.Data["percent"] != 25.0 || e.Profile != "app" {
		t.Fatalf("held event %+v", e)
	}
	// The next held sync with the same loss replaces the snapshot without
	// a second notification; the copy still stays.
	n := len(ev.kinds())
	if err := r.Sync(ctx, syncOf(full[10:])); err != nil {
		t.Fatal(err)
	}
	h2, _ := r.HeldSnapshot()
	if len(ev.kinds()) != n || h2.ID == h.ID {
		t.Fatalf("second hold: events %v, id %s→%s", ev.kinds()[n:], h.ID, h2.ID)
	}
	// A decision for the reviewed (older) snapshot is refused.
	if _, err := r.Decide(h.ID, true, "ops"); !errors.Is(err, ErrHeldChanged) {
		t.Fatalf("stale decision = %v", err)
	}
	// Reject: the copy stays, the next sync is compared with it again.
	if _, err := r.Decide(h2.ID, false, "ops"); err != nil {
		t.Fatal(err)
	}
	if e := ev.last(); e.Event != events.SyncRejected || e.Data["by"] != "ops" || e.Level != events.LevelMedium {
		t.Fatalf("rejected event %+v", e)
	}
	if _, ok := r.HeldSnapshot(); ok {
		t.Fatal("snapshot still held after rejection")
	}
	if _, err := r.Decide("", false, "ops"); !errors.Is(err, ErrNoHeld) {
		t.Fatalf("decision without a held snapshot = %v", err)
	}
	if err := r.Sync(ctx, syncOf(full[10:])); err != nil {
		t.Fatal(err)
	}
	h3, ok := r.HeldSnapshot()
	if !ok {
		t.Fatal("next sync not compared with the current copy")
	}
	// Approve: the snapshot becomes the copy and is written.
	if _, err := r.Decide(h3.ID, true, "ops"); err != nil {
		t.Fatal(err)
	}
	if data, _, _ := r.Current(); len(data.(copyOf)) != 30 || len(applied) != 3 || applied[2].Entries != 30 {
		t.Fatalf("approval did not apply: applied %d", len(applied))
	}
	if e := ev.last(); e.Event != events.SyncApproved || e.Data["by"] != "ops" {
		t.Fatalf("approved event %+v", e)
	}
	// 15% lost: applied at once.
	if err := r.Sync(ctx, syncOf(full[10:][:26])); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.HeldSnapshot(); ok || len(applied) != 4 {
		t.Fatalf("15%% loss held (applied %d)", len(applied))
	}
	schematest.CheckEvents(t, ev.ev...)
}

// TestReplica_HeldSupersededByGoodSync: a sync within the guard applies
// and drops a held snapshot.
func TestReplica_HeldSupersededByGoodSync(t *testing.T) {
	clk, ev := newClock(), &evSink{}
	var applied []*Snapshot
	r := guarded(clk, ev, &applied)
	full := names("u", 30)
	ctx := context.Background()
	_ = r.Sync(ctx, syncOf(full))
	_ = r.Sync(ctx, syncOf(full[15:]))
	if _, ok := r.HeldSnapshot(); !ok {
		t.Fatal("50% loss not held")
	}
	_ = r.Sync(ctx, syncOf(full))
	if _, ok := r.HeldSnapshot(); ok {
		t.Fatal("held snapshot kept after a sync within the guard")
	}
}

// TestReplica_Restore covers TESTING 63 at the replica: a copy from disk
// serves at once with its own age, the first sync starts at once and is
// guarded against it; a replica with a copy ignores Restore.
func TestReplica_Restore(t *testing.T) {
	clk, ev := newClock(), &evSink{}
	var applied []*Snapshot
	r := guarded(clk, ev, &applied)
	at := clk.now().Add(-2 * time.Hour)
	if !r.Restore(Snapshot{Data: names("u", 40), Entries: 40, At: at}) {
		t.Fatal("Restore refused on an empty replica")
	}
	if age, n, ok := r.Stats(); !ok || age != 2*time.Hour || n != 40 {
		t.Fatalf("stats = %v %d %v", age, n, ok)
	}
	if s := r.Snapshot(); s.Source != SourceDisk {
		t.Fatalf("source = %q", s.Source)
	}
	if d := r.delay(); d != 0 {
		t.Fatalf("delay after restore = %v, want 0", d)
	}
	if len(applied) != 0 {
		t.Fatal("a restored copy was written back")
	}
	if r.Restore(Snapshot{Data: names("x", 1), Entries: 1, At: at}) {
		t.Fatal("Restore replaced a copy")
	}
	_ = r.Sync(context.Background(), syncOf(nil))
	if _, ok := r.HeldSnapshot(); !ok {
		t.Fatal("an empty directory replaced the copy from disk")
	}
	_ = r.Sync(context.Background(), syncOf(names("u", 40)))
	if s := r.Snapshot(); s.Source != SourceUpstream || len(applied) != 1 {
		t.Fatalf("after sync: source %q applied %d", s.Source, len(applied))
	}
}

// TestStage38f_Publish: whatever makes a copy the current one goes through
// Publish, which may change what is served, and Revise changes the data of
// the current copy alone.
func TestStage38f_Publish(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	var applied []*Snapshot
	r := guarded(clk, events.Discard, &applied)
	var seen []string
	r.o.Publish = func(data any, set func(any)) {
		c, _ := data.(copyOf)
		seen = append(seen, c[0])
		set(append(copyOf{"mark"}, c...))
	}
	served := func() copyOf {
		data, _, ok := r.Current()
		if !ok {
			t.Fatal("no copy")
		}
		c, _ := data.(copyOf)
		return c
	}
	r.Revise(func(any) (any, bool) { t.Error("revised without a copy"); return nil, false })
	if !r.Restore(Snapshot{Data: names("a", 30), Entries: 30, At: clk.now()}) || r.Restore(Snapshot{Data: names("b", 30), Entries: 30, At: clk.now()}) {
		t.Fatal("restore: want the first copy only")
	}
	if got := served(); got[0] != "mark" || len(got) != 31 {
		t.Errorf("restored: %v", got)
	}
	if err := r.Sync(t.Context(), syncOf(names("a", 29))); err != nil {
		t.Fatal(err)
	}
	if got := served(); got[0] != "mark" || len(got) != 30 || len(applied) != 1 || len(applied[0].Data.(copyOf)) != 30 {
		t.Errorf("synced: %v, applied %d", got, len(applied))
	}
	if err := r.Sync(t.Context(), syncOf(names("a", 10))); err != nil {
		t.Fatal(err)
	}
	h, held := r.HeldSnapshot()
	if !held || len(served()) != 30 {
		t.Fatal("not held")
	}
	if _, err := r.Decide(h.ID, true, "admin"); err != nil {
		t.Fatal(err)
	}
	if got := served(); got[0] != "mark" || len(got) != 11 || len(applied) != 2 || len(applied[1].Data.(copyOf)) != 11 {
		t.Errorf("approved: %v, applied %d", got, len(applied))
	}
	if r.Recheck(Snapshot{Data: names("a", 30), Entries: 30, At: clk.now()}); len(served()) != 31 || r.Snapshot().Source != SourceDisk {
		t.Errorf("put back from disk: %d", len(served()))
	}
	if len(seen) != 4 {
		t.Errorf("published %d times: %v", len(seen), seen)
	}
	at := r.Snapshot().At
	tries := 0
	r.Revise(func(data any) (any, bool) {
		if tries++; tries == 1 { // another change comes first: it is not lost
			s := *r.snap.Load()
			s.Data = copyOf{"newer"}
			r.snap.Store(&s)
		}
		return append(copyOf{"revised"}, data.(copyOf)...), true
	})
	if got := served(); tries != 2 || len(got) != 2 || got[1] != "newer" || !r.Snapshot().At.Equal(at) || r.Snapshot().Source != SourceDisk {
		t.Errorf("revised: %v after %d tries", got, tries)
	}
	before := r.Snapshot()
	r.Revise(func(any) (any, bool) { return nil, false })
	if r.Snapshot() != before {
		t.Error("a copy without a change was replaced")
	}
}
