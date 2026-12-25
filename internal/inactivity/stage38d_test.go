package inactivity

import (
	"slices"
	"strings"
	"testing"

	"aldap/internal/store"
)

// TestStage38d_LeftLocks: a lock that stayed under a former key of its
// account when the records moved holds by that key, and moves to the new
// one when the account is found (SPEC §16.1, §34).
func TestStage38d_LeftLocks(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	hash := strings.Repeat("ab", 32)
	for _, k := range []string{"la/old", "lp/a/b/old", "la/" + hash, "la/both", "la/new2"} {
		if err := f.st.Put(store.BucketInactivity, k, []byte(`{"at":"2026-03-01T09:00:00Z","after_s":7}`)); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.tr.Load(); err != nil {
		t.Fatal(err)
	}
	if r := f.tr.LeftRefusal("old", "a/b"); r != "" {
		t.Errorf("a lock of the key today: %q", r)
	}
	if n, err := f.tr.Adopt(map[string]string{"old": "new"}); n != 0 || err != nil {
		t.Errorf("moved %d %v without a key left behind", n, err)
	}
	f.tr.SetLeft([]string{"old", "both"})
	if r := f.tr.LeftRefusal("old", "a/b"); r != ReasonAccount {
		t.Errorf("a lock left behind: %q", r)
	}
	if r := f.tr.LeftRefusal(hash, "a/b"); r != "" || f.tr.Unread("a/b") {
		t.Errorf("a lock of another account: %q", r)
	}
	n, err := f.tr.Adopt(map[string]string{"old": "new", "both": "new2", "same": "same"})
	if n != 3 || err != nil {
		t.Fatalf("moved %d %v, want 3", n, err)
	}
	want := []string{"la/" + hash, "la/new", "la/new2", "lp/a/b/new"}
	got := slices.Concat(f.records(t, "la/"), f.records(t, "lp/"))
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("records %q, want %q", got, want)
	}
	if r := f.tr.Refusal("new", "x"); r != ReasonAccount {
		t.Errorf("the lock under the new key: %q", r)
	}
	if l, err := f.tr.Restore("new", ""); err != nil || l.After != 7 {
		t.Errorf("lifted: %+v %v", l, err)
	}
	if r := f.tr.Refusal("new", "a/b"); r != ReasonApp {
		t.Errorf("the lock in the application: %q", r)
	}
	if n, err := (*Tracker)(nil).Adopt(map[string]string{"a": "b"}); n != 0 || err != nil {
		t.Errorf("nil tracker: %d %v", n, err)
	}

	// While the store is locked every former key counts.
	f.open(t, false)
	if err := f.tr.Load(); err != nil {
		t.Fatal(err)
	}
	if r := f.tr.LeftRefusal("new2", "x"); r != ReasonAccount || !f.tr.Unread("x") {
		t.Errorf("with the store locked: %q", r)
	}
	if n, err := f.tr.Adopt(map[string]string{"new2": "other"}); n != 0 || err != nil {
		t.Errorf("moved %d %v while the store is locked", n, err)
	}
}

// TestStage38d_Unread: only a lock that reaches the application and whose
// key is a hash may be of anybody.
func TestStage38d_Unread(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("ab", 32)
	for name, tt := range map[string]struct {
		key  string
		want bool
	}{
		"account": {"la/" + hash, true}, "application": {"lp/a/b/" + hash, true}, "another application": {"lp/c/" + hash, false},
		"objectGUID": {"la/0123456789abcdef0123456789abcdef", false}, "not a lock": {"sa/" + hash, false},
	} {
		f := newFixture(t)
		if err := f.st.Put(store.BucketInactivity, tt.key, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		f.open(t, false)
		if err := f.tr.Load(); err != nil {
			t.Fatal(err)
		}
		if got := f.tr.Unread("a/b"); got != tt.want {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
	if (*Tracker)(nil).Unread("a") || (*Tracker)(nil).LeftRefusal("a", "a") != "" {
		t.Error("nil tracker")
	}
	(*Tracker)(nil).SetLeft(nil)
}
