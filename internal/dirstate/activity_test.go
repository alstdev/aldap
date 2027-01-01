package dirstate

import (
	"testing"
	"time"
)

// TestActivity_Marks: the first action sets both times, later actions
// move the last one at most once an hour, a sign-in to the console is
// written at once, and Forget deletes the mark (SPEC §32.3).
func TestActivity_Marks(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	a := NewActivity(f.st, func() time.Time { return now })
	if _, ok, err := a.Get("k1"); err != nil || ok {
		t.Fatalf("before any action: ok=%v err=%v", ok, err)
	}
	if err := a.Touch("k1", false); err != nil {
		t.Fatal(err)
	}
	first := now
	now = now.Add(10 * time.Minute)
	if err := a.Touch("k1", false); err != nil {
		t.Fatal(err)
	}
	m, ok, err := a.Get("k1")
	if err != nil || !ok || !m.First.Equal(first) || !m.Last.Equal(first) || !m.Console.IsZero() {
		t.Fatalf("within the hour: %+v ok=%v err=%v", m, ok, err)
	}
	if err := a.Touch("k1", true); err != nil {
		t.Fatal(err)
	}
	m, _, _ = a.Get("k1")
	if !m.Console.Equal(now) || !m.Last.Equal(now) || !m.First.Equal(first) {
		t.Fatalf("admin panel sign-in: %+v", m)
	}
	now = now.Add(2 * time.Hour)
	if err := a.Touch("k1", false); err != nil {
		t.Fatal(err)
	}
	if m, _, _ = a.Get("k1"); !m.Last.Equal(now) {
		t.Fatalf("after the hour: %+v", m)
	}
	if err := a.Touch("", false); err != nil {
		t.Fatal(err)
	}
	keys, err := a.Keys()
	if err != nil || len(keys) != 1 || !keys["k1"] {
		t.Fatalf("keys: %v %v", keys, err)
	}
	if err := a.Forget("k1"); err != nil {
		t.Fatal(err)
	}
	if err := a.Forget("k1"); err != nil {
		t.Fatalf("forget twice: %v", err)
	}
	if _, ok, err := a.Get("k1"); err != nil || ok {
		t.Fatalf("after forget: ok=%v err=%v", ok, err)
	}
	var nilA *Activity
	if err := nilA.Touch("k1", true); err != nil {
		t.Fatal(err)
	}
}
