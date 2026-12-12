package vdir

// Stage 25f: the decisions of the owner on the findings of the Stage 25e
// audit (docs/DECISIONS.md, rows of 2026-12-12).

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"testing"
	"time"

	"aldap/internal/cache"
	"aldap/internal/config"
	"aldap/internal/dirstate"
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

// expiryReplica is a replica of the vault mode over the fixture: the guard
// and the end-date warning with the given [directory] thresholds.
func expiryReplica(t *testing.T, f *fixture, g dirstate.Guard) *cache.Replica {
	t.Helper()
	rep := cache.NewReplica(cache.ReplicaOptions{Profile: "app", Upstream: "ad-test", Interval: time.Hour, Events: f.ev, Logger: slog.New(slog.DiscardHandler),
		Guard: func(cur, next any) (dirstate.Diff, bool) {
			d := GuardDiff(cur, next, time.Now(), g.RespectLockout)
			return d, g.Holds(d)
		},
		Expiry: func(cur, next any) (dirstate.ExpiryDiff, bool) {
			d := ExpiryDiff(cur, next)
			return d, g.Warns(d)
		}})
	if err := rep.Sync(context.Background(), f.d.SyncReplica); err != nil {
		t.Fatal(err)
	}
	return rep
}

// setEnds sets accountExpires of the first n accounts of the copy that
// have access to at.
func setEnds(t *testing.T, f *fixture, rep *cache.Replica, n int, at time.Time) {
	t.Helper()
	v := strconv.FormatInt(dirstate.ToFileTime(at), 10)
	for _, a := range ReplicaAccounts(rep.Snapshot().Data) {
		if n == 0 {
			return
		}
		if a.Refusal(time.Now(), false) != "" {
			continue
		}
		f.setAttr(t, a.DN, "accountExpires", v)
		n--
	}
	if n > 0 {
		t.Fatalf("the fixture lacks %d accounts with access", n)
	}
}

// TestStage25f_ExpiryWarning: scenario 152. A sync that sets end dates of
// more than guard_percent of the accounts is applied and raises
// sync_expiry_warning (high); moving them later
// raises nothing, nor does a share under the limit; guard_min_users above the size of the copy silences it.
func TestStage25f_ExpiryWarning(t *testing.T) {
	f := accessFixture(t, false)
	rep := expiryReplica(t, f, dirstate.Guard{Percent: 20, MinUsers: 1})
	before := rep.Snapshot()
	total := before.Entries
	over := total*20/100 + 1
	soon := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	setEnds(t, f, rep, over, soon)
	if err := rep.Sync(context.Background(), f.d.SyncReplica); err != nil {
		t.Fatal(err)
	}
	if rep.Snapshot() == before {
		t.Fatal("the snapshot that sets end dates was not applied")
	}
	if _, held := rep.HeldSnapshot(); held {
		t.Fatal("the snapshot that sets end dates was held")
	}
	ev := f.ev.last(events.SyncExpiryWarning)
	if ev == nil || ev.Level != events.LevelHigh || ev.Data["changed"] != over || ev.Data["earliest"] != soon.Format(time.RFC3339) {
		t.Fatalf("sync_expiry_warning after %d of %d end dates: %+v", over, total, ev)
	}
	n := f.ev.countOf(events.SyncExpiryWarning)

	// The same dates moved later: not counted.
	setEnds(t, f, rep, over, soon.Add(24*time.Hour))
	if err := rep.Sync(context.Background(), f.d.SyncReplica); err != nil {
		t.Fatal(err)
	}
	if f.ev.countOf(events.SyncExpiryWarning) != n {
		t.Fatal("dates moved later raised sync_expiry_warning")
	}
	f.ev.check(t)

	// At the limit: no warning; with guard_min_users above the copy: none.
	for _, tc := range []struct {
		name  string
		g     dirstate.Guard
		count int
	}{
		{"under the limit", dirstate.Guard{Percent: 20, MinUsers: 1}, total * 20 / 100},
		{"guard_min_users", dirstate.Guard{Percent: 20, MinUsers: total + 1}, over},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := accessFixture(t, false)
			rep := expiryReplica(t, f, tc.g)
			setEnds(t, f, rep, tc.count, soon)
			if err := rep.Sync(context.Background(), f.d.SyncReplica); err != nil {
				t.Fatal(err)
			}
			if ev := f.ev.last(events.SyncExpiryWarning); ev != nil {
				t.Fatalf("%d of %d end dates: %+v", tc.count, total, ev)
			}
		})
	}
}

// countOf returns the number of collected events of a kind.
func (s *sink) countOf(kind string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.ev {
		if e.Event == kind {
			n++
		}
	}
	return n
}
