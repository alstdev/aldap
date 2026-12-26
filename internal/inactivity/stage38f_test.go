package inactivity

import (
	"slices"
	"testing"

	"aldap/internal/store"
)

// TestStage38f_LocksFollow: the locks of an account whose entry has another
// DN now move to its present key, in every application; one that is there
// already stays (SPEC §16.1, §34).
func TestStage38f_LocksFollow(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for k, v := range map[string]string{
		"la/old": `{"at":"2026-03-01T09:00:00Z","after_s":7}`, "lp/app/old": `{"at":"2026-03-01T09:00:00Z","after_s":8}`,
		"la/new": `{"at":"2026-03-01T09:00:00Z","after_s":9}`, "la/other": `{"at":"2026-03-01T09:00:00Z","after_s":7}`,
	} {
		if err := f.st.Put(store.BucketInactivity, k, []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.tr.Load(); err != nil {
		t.Fatal(err)
	}
	if n, err := f.tr.Follow(map[string]string{"old": "new", "other": "other", "nobody": "x"}); n != 2 || err != nil {
		t.Fatalf("moved %d %v, want 2", n, err)
	}
	got := slices.Concat(f.records(t, "la/"), f.records(t, "lp/"))
	slices.Sort(got)
	if want := []string{"la/new", "la/other", "lp/app/new"}; !slices.Equal(got, want) {
		t.Errorf("records %q, want %q", got, want)
	}
	if r := f.tr.Refusal("old", "app"); r != "" {
		t.Errorf("the former key: %q", r)
	}
	if l, err := f.tr.Restore("new", ""); err != nil || l.After != 9 {
		t.Errorf("the lock that was there: %+v %v", l, err)
	}
	if r := f.tr.Refusal("new", "app"); r != ReasonApp {
		t.Errorf("the lock in the application: %q", r)
	}
}
