package cache

import (
	"context"
	"log/slog"
	"slices"
	"testing"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/events"
)

// expiring is test data: account names with an end date or none.
type expiring map[string]time.Time

func expAccounts(v any) []dirstate.Account {
	c, _ := v.(expiring)
	out := make([]dirstate.Account, 0, len(c))
	for n, at := range c {
		a := dirstate.Account{GUID: n, DN: "cn=" + n, SAM: n}
		if !at.IsZero() {
			a.Expires = dirstate.ToFileTime(at)
		}
		out = append(out, a)
	}
	return out
}

// expiringReplica holds every sync that loses an account and warns on end
// dates over 20% of 20 or more accounts.
func expiringReplica(ev events.Sink) *Replica {
	g := dirstate.Guard{Percent: 20, MinUsers: 20}
	return NewReplica(ReplicaOptions{Profile: "app", Upstream: "ad", Interval: time.Minute, Events: ev, Logger: slog.New(slog.DiscardHandler),
		Guard: func(cur, next any) (dirstate.Diff, bool) {
			d := dirstate.Compare(expAccounts(cur), expAccounts(next), time.Now(), false)
			return d, g.Holds(d)
		},
		Expiry: func(cur, next any) (dirstate.ExpiryDiff, bool) {
			d := dirstate.CompareExpiry(expAccounts(cur), expAccounts(next))
			return d, g.Warns(d)
		}})
}

func expSync(c expiring) SyncFunc {
	return func(context.Context) (any, int, error) { return c, len(c), nil }
}

// TestStage25f_Replica_ExpiryWarning: sync_expiry_warning follows the copy
// that becomes the current one: a sync applied within the guard warns, a
// held one does not until it is approved, a rejected one never (SPEC
// §17.3, scenario 152).
func TestStage25f_Replica_ExpiryWarning(t *testing.T) {
	ev := &evSink{}
	r := expiringReplica(ev)
	ctx := context.Background()
	soon := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 2, 0)
	base := expiring{}
	for _, n := range names("u", 40) {
		base[n] = time.Time{}
	}
	if err := r.Sync(ctx, expSync(base)); err != nil {
		t.Fatal(err)
	}
	// 10 of 40 end dates (25%): applied with a warning.
	dated := expiring{}
	for i, n := range names("u", 40) {
		dated[n] = time.Time{}
		if i < 10 {
			dated[n] = soon
		}
	}
	if err := r.Sync(ctx, expSync(dated)); err != nil {
		t.Fatal(err)
	}
	if got := slices.Index(ev.kinds(), events.SyncExpiryWarning); got < 0 {
		t.Fatalf("no sync_expiry_warning: %v", ev.kinds())
	}
	if data, _, _ := r.Current(); len(data.(expiring)) != 40 || !data.(expiring)[names("u", 1)[0]].Equal(soon) {
		t.Fatal("the snapshot with end dates was not applied")
	}

	// A snapshot that loses 10 accounts and sets end dates earlier is
	// held: no warning until it is approved.
	held := expiring{}
	for i, n := range names("u", 40)[10:] {
		held[n] = time.Time{}
		if i < 10 {
			held[n] = soon.Add(-24 * time.Hour)
		}
	}
	ev.ev = nil
	if err := r.Sync(ctx, expSync(held)); err != nil {
		t.Fatal(err)
	}
	h, ok := r.HeldSnapshot()
	if !ok || slices.Contains(ev.kinds(), events.SyncExpiryWarning) {
		t.Fatalf("held %v, events %v", ok, ev.kinds())
	}
	if _, err := r.Decide(h.ID, true, "admin"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ev.kinds(), events.SyncExpiryWarning) {
		t.Fatalf("approval of a snapshot that sets 10 of 40 end dates earlier: %v", ev.kinds())
	}
}
