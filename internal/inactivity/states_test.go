package inactivity

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// stateText writes a state as key[@profile] soon|locked date.
func stateText(s State) string {
	k := s.Key
	if s.Profile != "" {
		k += "@" + s.Profile
	}
	word := "soon"
	if s.Locked {
		word = "locked"
	}
	return fmt.Sprintf("%s %s %s", k, word, s.Date.Format(time.DateOnly))
}

func (f *fixture) states(t *testing.T, accounts ...Account) []string {
	t.Helper()
	got, err := f.tr.States(accounts, f.horizon)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(got))
	for _, s := range got {
		out = append(out, stateText(s))
	}
	return out
}

// TestTracker_States: the coming lock shows within the warning period of
// its rule, the lock once set; the warning "off" shows the lock only, an
// account locked whole has no coming lock of an application, an exempt
// account nothing (SPEC §34.3, TESTING.md 292).
func TestTracker_States(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := f.now
	l := Limits{Account: Rule{After: limit, Warning: warning}, Apps: map[string]Rule{
		"wiki": {After: 10 * day, Warning: 2 * day},
		"chat": {After: 10 * day},
	}}
	f.note(t, l)
	acc := Account{Key: "aa", Profiles: []string{"chat", "wiki"}, Last: t0}
	svc := Account{Key: "svc", Profiles: []string{"wiki"}, Exempt: true}
	f.sweep(t, acc, svc)
	if got := f.states(t, acc, svc); len(got) != 0 {
		t.Fatalf("at the start: %v", got)
	}

	// The applications count from the change: the grace of wiki (2 days)
	// ends before its limit (10 days); chat has no warning.
	f.now = t0.Add(8 * day)
	want := []string{"aa@wiki soon 2026-03-11"}
	if got := f.states(t, acc, svc); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	f.now = t0.Add(10 * day)
	f.sweep(t, acc, svc)
	want = []string{"aa@chat locked 2026-03-11", "aa@wiki locked 2026-03-11"}
	if got := f.states(t, acc, svc); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	// The account counts from its last action: 30 days, 14 of warning.
	f.now = t0.Add(16 * day)
	want = []string{"aa soon 2026-03-31", "aa@chat locked 2026-03-11", "aa@wiki locked 2026-03-11"}
	if got := f.states(t, acc, svc); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// A lock already due shows the next pass.
	f.now = t0.Add(31 * day)
	if got := f.states(t, acc); got[0] != "aa soon 2026-04-01" {
		t.Fatalf("due lock: got %v", got)
	}
	f.sweep(t, acc)
	want = []string{"aa locked 2026-04-01", "aa@chat locked 2026-03-11", "aa@wiki locked 2026-03-11"}
	if got := f.states(t, acc); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	// Locked whole: no coming lock of an application.
	g := newFixture(t)
	g.note(t, l)
	bob := Account{Key: "bb", Profiles: []string{"wiki"}, Last: t0.Add(-60 * day)}
	g.sweep(t, bob)
	g.now = t0.Add(warning)
	g.sweep(t, bob)
	if got := g.states(t, bob); !slices.Equal(got, []string{"bb locked 2026-03-15", "bb@wiki locked 2026-03-15"}) {
		t.Fatalf("got %v", got)
	}
	if _, err := g.tr.Restore("bb", "wiki"); err != nil {
		t.Fatal(err)
	}
	if got := g.states(t, bob); !slices.Equal(got, []string{"bb locked 2026-03-15"}) {
		t.Fatalf("locked whole: got %v", got)
	}
	if !g.tr.On() || (*Tracker)(nil).On() {
		t.Fatal("On")
	}
	if got := g.tr.LockIndex(); !slices.Equal(got["bb"], []string{""}) {
		t.Fatalf("index: %v", got)
	}
	if got := g.tr.LocksOf("bb"); len(got) != 1 || stateText(got[0]) != "bb locked 2026-03-15" {
		t.Fatalf("locks of bb: %v", got)
	}
	if (*Tracker)(nil).LocksOf("bb") != nil || g.tr.LocksOf("") != nil {
		t.Fatal("LocksOf without a tracker or a key")
	}
	// A horizon of its own shows a lock beyond the warning period, the
	// warning "off" too.
	f2 := newFixture(t)
	f2.note(t, l)
	f2.sweep(t, acc)
	f2.horizon = 10 * day
	if got := f2.states(t, acc); !slices.Equal(got, []string{"aa@chat soon 2026-03-11", "aa@wiki soon 2026-03-11"}) {
		t.Fatalf("horizon: got %v", got)
	}
	f2.horizon = 0
	if got := f2.states(t, acc); len(got) != 0 {
		t.Fatalf("horizon 0: got %v", got)
	}
	if got, err := (*Tracker)(nil).States([]Account{bob}, ByWarning); got != nil || err != nil || (*Tracker)(nil).LockIndex() != nil {
		t.Fatal("nil tracker")
	}
}

func TestSplitLock(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, key, profile string }{
		{"la/k1", "k1", ""},
		{"lp/wiki/k1", "k1", "wiki"},
	} {
		if k, p := splitLock(tc.in); k != tc.key || p != tc.profile {
			t.Errorf("%s: got %s %s", tc.in, k, p)
		}
	}
}
