package inactivity

import (
	"errors"
	"slices"
	"testing"
	"time"

	"aldap/internal/store"
)

// TestTracker_Copy: one person with a new entry stays locked for inactivity as
// the former one was, with the same dates, and what the new one is locked from
// already does not change (SPEC §50.3).
func TestTracker_Copy(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := f.now
	l := accountRule()
	l.Apps = appRule("chat", "wiki").Apps
	f.note(t, l)
	old, fresh := Account{Key: "aa", Profiles: []string{"chat", "wiki"}}, Account{Key: "bb", Profiles: []string{"chat"}}
	f.sweep(t, old)
	f.now = t0.Add(day)
	f.sweep(t, old, fresh)
	f.now = t0.Add(limit)
	if got := f.sweep(t, old, fresh); !slices.Equal(got, []string{"aa", "aa@chat", "aa@wiki"}) {
		t.Fatalf("locked: %v", got)
	}
	f.now = t0.Add(limit + day)
	if got := f.sweep(t, old, fresh); !slices.Equal(got, []string{"bb", "bb@chat"}) {
		t.Fatalf("locked a day later: %v", got)
	}
	if _, err := f.tr.Restore("bb", ""); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"", "bb"}, {"aa", ""}, {"aa", "aa"}, {"nobody", "bb"}} {
		if err := f.tr.Copy(c[0], c[1]); err != nil {
			t.Errorf("copy %q: %v", c, err)
		}
	}
	if _, ok := f.tr.AccountLocked("bb"); ok {
		t.Fatal("locked by a copy of nothing")
	}
	if err := (*Tracker)(nil).Copy("aa", "bb"); err != nil {
		t.Errorf("without a rule: %v", err)
	}

	// Locked: nothing is copied, and the one who decides is told.
	f.open(t, false)
	if err := f.tr.Load(); err != nil {
		t.Fatal(err)
	}
	if err := f.tr.Copy("aa", "bb"); !errors.Is(err, store.ErrLocked) {
		t.Errorf("a locked store: %v", err)
	}
	f.open(t, true)
	if err := f.tr.Load(); err != nil {
		t.Fatal(err)
	}
	if err := f.tr.Copy("aa", "bb"); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		if lock, ok := f.tr.AccountLocked("bb"); !ok || !lock.At.Equal(t0.Add(limit)) {
			t.Errorf("%s: the account: %+v %v", when, lock, ok)
		}
		at := map[string]time.Time{}
		for _, s := range f.tr.LocksOf("bb") {
			at[s.Profile] = s.Date
		}
		if len(at) != 3 || !at["wiki"].Equal(t0.Add(limit)) || !at["chat"].Equal(t0.Add(limit+day)) {
			t.Errorf("%s: the applications: %v", when, at)
		}
	}
	check("copied")
	f.open(t, true)
	if err := f.tr.Load(); err != nil {
		t.Fatal(err)
	}
	check("after a restart")
	if lock, ok := f.tr.AccountLocked("aa"); !ok || !lock.At.Equal(t0.Add(limit)) {
		t.Errorf("the former entry: %+v %v", lock, ok)
	}
}
