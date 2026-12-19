package vault

import (
	"testing"
	"time"

	"aldap/internal/store"
)

// TestAges covers the age of passwords (SPEC §31.9, TESTING 250): the end
// of the age, the warning period and a limit turned on or shortened that
// ends no password earlier than the warning period after the change.
func TestAges(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	v := f.v
	day := 24 * time.Hour
	start := f.clk.now()
	set := start.Add(-400 * day) // an old password
	a := Age{Max: 90 * day, Warning: 14 * day}

	if got := v.Expires(AgeMain, set, Age{Warning: a.Warning}); !got.IsZero() {
		t.Fatalf("no limit: %v", got)
	}
	if got := v.Expires(AgeMain, time.Time{}, a); !got.IsZero() {
		t.Fatalf("no password: %v", got)
	}
	// Turned on now: the old password ends after the warning period.
	if err := v.NoteAges(map[string]time.Duration{AgeMain: a.Max, AgeConsole: 0, AgeApp("chat"): 30 * day}); err != nil {
		t.Fatal(err)
	}
	if got, want := v.Expires(AgeMain, set, a), start.Add(a.Warning); !got.Equal(want) {
		t.Fatalf("old password ends %v, want %v", got, want)
	}
	// A new password ends after the limit.
	fresh := start.Add(day)
	if got, want := v.Expires(AgeMain, fresh, a), fresh.Add(a.Max); !got.Equal(want) {
		t.Fatalf("new password ends %v, want %v", got, want)
	}
	// A longer limit keeps the time of the change; a shorter one starts
	// the warning period again.
	f.clk.add(10 * day)
	if err := v.NoteAges(map[string]time.Duration{AgeMain: 180 * day, AgeApp("chat"): 30 * day}); err != nil {
		t.Fatal(err)
	}
	if got, want := v.Expires(AgeMain, set, Age{Max: 180 * day, Warning: a.Warning}), start.Add(a.Warning); !got.Equal(want) {
		t.Fatalf("longer limit: %v, want %v", got, want)
	}
	if err := v.NoteAges(map[string]time.Duration{AgeMain: 60 * day, AgeApp("chat"): 30 * day}); err != nil {
		t.Fatal(err)
	}
	if got, want := v.Expires(AgeMain, set, Age{Max: 60 * day, Warning: a.Warning}), f.clk.now().Add(a.Warning); !got.Equal(want) {
		t.Fatalf("shorter limit: %v, want %v", got, want)
	}
	// Off and on again: a new change.
	f.clk.add(day)
	if err := v.NoteAges(map[string]time.Duration{AgeMain: 0, AgeApp("chat"): 30 * day}); err != nil {
		t.Fatal(err)
	}
	if err := v.NoteAges(map[string]time.Duration{AgeMain: 60 * day, AgeApp("chat"): 30 * day}); err != nil {
		t.Fatal(err)
	}
	if got, want := v.Expires(AgeMain, set, Age{Max: 60 * day, Warning: a.Warning}), f.clk.now().Add(a.Warning); !got.Equal(want) {
		t.Fatalf("on again: %v, want %v", got, want)
	}
	// The record of each kind is its own; one of a dropped kind goes.
	if got, want := v.Expires(AgeApp("chat"), set, Age{Max: 30 * day, Warning: a.Warning}), start.Add(a.Warning); !got.Equal(want) {
		t.Fatalf("application: %v, want %v", got, want)
	}
	if err := v.NoteAges(map[string]time.Duration{AgeMain: 60 * day}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Get(store.BucketSettings, settingAgePrefix+AgeApp("chat")); err == nil {
		t.Fatal("the record of a dropped kind stays")
	}
	// Unrecorded: counted from now, never expired.
	if got := v.Expires(AgeApp("mail"), set, Age{Max: day, Warning: a.Warning}); got.Before(f.clk.now().Add(a.Warning)) {
		t.Fatalf("unrecorded kind ends %v", got)
	}
	if err := v.NoteAges(map[string]time.Duration{"": day}); err == nil {
		t.Fatal("an empty kind is accepted")
	}
}

// TestAgeStateOf: the states of a password by the end of its age.
func TestAgeStateOf(t *testing.T) {
	t.Parallel()
	end := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	w := 14 * 24 * time.Hour
	for _, c := range []struct {
		expires, now time.Time
		want         string
	}{
		{time.Time{}, end, AgeOK},
		{end, end.Add(-w - time.Second), AgeOK},
		{end, end.Add(-w), AgeExpiring},
		{end, end.Add(-time.Second), AgeExpiring},
		{end, end, AgeExpired},
		{end, end.Add(time.Hour), AgeExpired},
	} {
		if got := AgeStateOf(c.expires, c.now, w); got != c.want {
			t.Errorf("AgeStateOf(%v, %v) = %q, want %q", c.expires, c.now, got, c.want)
		}
	}
}

// TestAges_Locked: the limits cannot be recorded while the store is
// locked; nothing ends early meanwhile.
func TestAges_Locked(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	st, _, _, _ := newStore(t) // not unlocked
	v := f.open(t, st)
	if err := v.NoteAges(map[string]time.Duration{AgeMain: 24 * time.Hour}); err == nil {
		t.Fatal("recorded while locked")
	}
	set := f.clk.now().Add(-1000 * 24 * time.Hour)
	if got := v.Expires(AgeMain, set, Age{Max: 24 * time.Hour, Warning: 24 * time.Hour}); got.Before(f.clk.now().Add(24 * time.Hour)) {
		t.Fatalf("ends %v while locked", got)
	}
}
